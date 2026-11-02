#!/usr/bin/env bash
# Standardized AWS launch for the x86 lab. Runs on your laptop (needs AWS CLI v2
# + rsync): provisions a bare-metal EC2 host, syncs x86/ to it, and runs make
# targets there. Idempotent — the instance is found by its Name tag, so every
# command can be re-run safely.
#
# Usage: aws/ec2_lab.sh <command> [args]
#   up            launch + setup (one-shot: ends with a bootstrapped host)
#   launch        Create key pair + security group if missing, start the instance
#   setup         Wait for SSH, sync x86/, run 'make bootstrap' on the host
#   sync          rsync x86/ to the host (excludes build/)
#   run T...      Run 'make T...' on the host, detached so it survives SSH drops
#                 (output also logged to ~/.ec2_lab_run.log on the host).
#                 e.g.: run up test install-zeek demo
#   fetch-logs    Copy the host's build/zeek-logs/ to x86/build/zeek-logs-aws/
#   ssh [cmd]     SSH to the host (use tmux there for long runs)
#   status        Show instance id, state, type, public IP
#   allow-ip      Allow SSH from your current public IP (after changing networks)
#   stop | start  Stop/start the instance (root volume persists; IP changes)
#   terminate     Delete the instance and its root volume
#
# Config (env vars):
#   INSTANCE_TYPE    c5.metal          any *.metal type (m5zn.metal needs half the vCPU quota)
#   ROOT_GB          60                root EBS size; base VDI + 3 clones + Zeek
#   AUTO_STOP_HOURS  4                 power off N hours after each boot (0 = off)
#   LAB_NAME         synthetic-range-lab   Name tag; run several labs by changing it
#   KEY_NAME         synthetic-range   EC2 key pair (imported from SSH_KEY.pub if missing)
#   SSH_KEY          ~/.ssh/id_ed25519 private key used to reach the host
#   SUBNET_ID        (default VPC)     must auto-assign public IPs
#   AWS_REGION / AWS_PROFILE           standard AWS CLI settings

set -euo pipefail
source "$(dirname "$0")/../scripts/lib.sh"

INSTANCE_TYPE="${INSTANCE_TYPE:-c5.metal}"
ROOT_GB="${ROOT_GB:-60}"
AUTO_STOP_HOURS="${AUTO_STOP_HOURS:-4}"
LAB_NAME="${LAB_NAME:-synthetic-range-lab}"
KEY_NAME="${KEY_NAME:-synthetic-range}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519}"
SG_NAME="${LAB_NAME}-ssh"
REMOTE_USER="ubuntu"
REMOTE_DIR="synthetic-meta/x86"
AMI_PARAM="/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
# EC2 "Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances" vCPU quota
VCPU_QUOTA_CODE="L-1216C47A"

SSH_OPTS=(
    -i "$SSH_KEY"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ServerAliveInterval=30
    -o ServerAliveCountMax=10
    -o TCPKeepAlive=yes
    -o ConnectTimeout=10
)

awst() { aws --output text "$@"; }

# ── Preflight ─────────────────────────────────────────────────────────────────
preflight() {
    require_command aws "Install AWS CLI v2 (macOS: brew install awscli)."
    require_command rsync
    require_command curl
    aws sts get-caller-identity >/dev/null 2>&1 \
        || die "AWS credentials not configured. Run: aws configure  (or: aws sso login)"
    AWS_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
    [[ -n "$AWS_REGION" ]] || die "No AWS region set. Example: export AWS_REGION=us-east-1"
    export AWS_REGION
    [[ -f "$SSH_KEY" && -f "${SSH_KEY}.pub" ]] \
        || die "SSH key pair not found at ${SSH_KEY}(.pub). Run: ssh-keygen -t ed25519"
}

# ── Lookups ───────────────────────────────────────────────────────────────────
instance_id() {
    awst ec2 describe-instances \
        --filters "Name=tag:Name,Values=${LAB_NAME}" \
                  "Name=instance-state-name,Values=pending,running,stopping,stopped" \
        --query 'Reservations[].Instances[].InstanceId' | awk '{print $1}'
}

require_instance() {
    INSTANCE_ID="$(instance_id)"
    [[ -n "$INSTANCE_ID" ]] || die "No instance tagged Name=${LAB_NAME} in ${AWS_REGION}. Run: $0 launch"
}

instance_field() {
    awst ec2 describe-instances --instance-ids "$INSTANCE_ID" \
        --query "Reservations[0].Instances[0].$1"
}

require_host() {
    require_instance
    local state
    state="$(instance_field State.Name)"
    [[ "$state" == "running" ]] || die "Instance ${INSTANCE_ID} is '${state}'. Run: $0 start"
    HOST_IP="$(instance_field PublicIpAddress)"
    [[ -n "$HOST_IP" && "$HOST_IP" != "None" ]] || die "Instance ${INSTANCE_ID} has no public IP (check SUBNET_ID auto-assigns one)."
}

vpc_id() {
    local vpc
    if [[ -n "${SUBNET_ID:-}" ]]; then
        vpc="$(awst ec2 describe-subnets --subnet-ids "$SUBNET_ID" --query 'Subnets[0].VpcId')"
    else
        vpc="$(awst ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId')"
    fi
    [[ -n "$vpc" && "$vpc" != "None" ]] || die "No default VPC in ${AWS_REGION}. Set SUBNET_ID to a public subnet."
    echo "$vpc"
}

# ── Account resources (idempotent) ────────────────────────────────────────────
check_quota() {
    local need have
    need="$(awst ec2 describe-instance-types --instance-types "$INSTANCE_TYPE" \
        --query 'InstanceTypes[0].VCpuInfo.DefaultVCpus' 2>/dev/null)" \
        || die "Instance type ${INSTANCE_TYPE} is not offered in ${AWS_REGION}."
    have="$(awst service-quotas get-service-quota --service-code ec2 --quota-code "$VCPU_QUOTA_CODE" \
        --query 'Quota.Value' 2>/dev/null || true)"
    if [[ -z "$have" ]]; then
        log_warn "Could not read the EC2 vCPU quota; ${INSTANCE_TYPE} needs ${need} vCPUs."
    elif (( ${have%.*} < need )); then
        die "${INSTANCE_TYPE} needs ${need} vCPUs but your On-Demand Standard quota in ${AWS_REGION} is ${have%.*}. Request more:
    aws service-quotas request-service-quota-increase --service-code ec2 --quota-code ${VCPU_QUOTA_CODE} --desired-value ${need}"
    else
        log_ok "vCPU quota ${have%.*} ≥ ${need} needed for ${INSTANCE_TYPE}"
    fi
}

ensure_key_pair() {
    if aws ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
        log_ok "Key pair '${KEY_NAME}' exists (must match ${SSH_KEY}.pub)"
    else
        aws ec2 import-key-pair --key-name "$KEY_NAME" \
            --public-key-material "fileb://${SSH_KEY}.pub" >/dev/null
        log_ok "Imported ${SSH_KEY}.pub as key pair '${KEY_NAME}'"
    fi
}

ensure_sg() {
    local vpc
    vpc="$(vpc_id)"
    SG_ID="$(awst ec2 describe-security-groups \
        --filters "Name=group-name,Values=${SG_NAME}" "Name=vpc-id,Values=${vpc}" \
        --query 'SecurityGroups[0].GroupId')"
    if [[ -z "$SG_ID" || "$SG_ID" == "None" ]]; then
        SG_ID="$(awst ec2 create-security-group --group-name "$SG_NAME" --vpc-id "$vpc" \
            --description "SSH to ${LAB_NAME}" --query GroupId)"
        log_ok "Created security group ${SG_NAME} (${SG_ID})"
    fi
    allow_my_ip
}

allow_my_ip() {
    local ip out
    ip="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"
    [[ -n "$ip" ]] || die "Could not determine your public IP"
    if out="$(aws ec2 authorize-security-group-ingress --group-id "$SG_ID" \
            --protocol tcp --port 22 --cidr "${ip}/32" 2>&1)"; then
        log_ok "Allowed SSH from ${ip}/32"
    elif grep -q 'InvalidPermission.Duplicate' <<<"$out"; then
        log_ok "SSH from ${ip}/32 already allowed"
    else
        die "$out"
    fi
}

# Cost guard: a systemd timer that powers the host off AUTO_STOP_HOURS after
# every boot. Extend a session on the host with: sudo systemctl stop lab-auto-stop.timer
write_user_data() {
    cat > "$1" <<EOF
#cloud-config
write_files:
  - path: /etc/systemd/system/lab-auto-stop.service
    content: |
      [Unit]
      Description=Power off the lab host (cost guard)
      [Service]
      Type=oneshot
      ExecStart=/usr/bin/systemctl poweroff
  - path: /etc/systemd/system/lab-auto-stop.timer
    content: |
      [Unit]
      Description=Power off the lab host ${AUTO_STOP_HOURS}h after boot
      [Timer]
      OnBootSec=${AUTO_STOP_HOURS}h
      [Install]
      WantedBy=timers.target
runcmd:
  - systemctl daemon-reload
  - systemctl enable --now lab-auto-stop.timer
EOF
}

wait_running() {
    log_info "Waiting for ${INSTANCE_ID} to reach 'running' (bare-metal boots take 5–15 min)..."
    # A single 'wait' gives up after 10 min; allow two rounds.
    aws ec2 wait instance-running --instance-ids "$INSTANCE_ID" 2>/dev/null \
        || aws ec2 wait instance-running --instance-ids "$INSTANCE_ID"
    log_ok "${INSTANCE_ID} running at $(instance_field PublicIpAddress)"
}

# ── Commands ──────────────────────────────────────────────────────────────────
cmd_launch() {
    INSTANCE_ID="$(instance_id)"
    if [[ -n "$INSTANCE_ID" ]]; then
        log_info "Instance ${INSTANCE_ID} already exists ($(instance_field State.Name)). Use 'start' if stopped."
        return 0
    fi

    check_quota
    ensure_key_pair
    ensure_sg

    local ami root_dev ud
    ami="$(awst ssm get-parameter --name "$AMI_PARAM" --query Parameter.Value)"
    root_dev="$(awst ec2 describe-images --image-ids "$ami" --query 'Images[0].RootDeviceName')"
    log_info "Ubuntu 24.04 AMI: ${ami}"

    local args=(
        --image-id "$ami"
        --instance-type "$INSTANCE_TYPE"
        --key-name "$KEY_NAME"
        --security-group-ids "$SG_ID"
        --block-device-mappings "DeviceName=${root_dev},Ebs={VolumeSize=${ROOT_GB},VolumeType=gp3,DeleteOnTermination=true}"
        --instance-initiated-shutdown-behavior stop
        --metadata-options HttpTokens=required
        --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${LAB_NAME}}]"
                             "ResourceType=volume,Tags=[{Key=Name,Value=${LAB_NAME}}]"
        --query 'Instances[0].InstanceId'
    )
    [[ -n "${SUBNET_ID:-}" ]] && args+=(--subnet-id "$SUBNET_ID")
    if (( AUTO_STOP_HOURS > 0 )); then
        ud="$(mktemp)"
        write_user_data "$ud"
        args+=(--user-data "file://${ud}")
    fi

    log_info "Launching ${INSTANCE_TYPE} (${ROOT_GB} GB root, auto-stop ${AUTO_STOP_HOURS}h) in ${AWS_REGION}..."
    INSTANCE_ID="$(awst ec2 run-instances "${args[@]}")" \
        || die "run-instances failed. If the type is unavailable in this AZ, set SUBNET_ID to a subnet in another AZ."
    [[ -n "${ud:-}" ]] && rm -f "$ud"
    log_ok "Launched ${INSTANCE_ID}"
    wait_running
}

wait_ssh() {
    # Optional $1: timeout in seconds. Default 1200s (fresh boot is quick); a
    # bare-metal REBOOT is far slower (POST alone can take 15-30 min), so the
    # reboot path passes a longer value — otherwise we'd give up before the box
    # is back and skip the follow-up work.
    local timeout="${1:-1200}"
    log_info "Waiting for SSH on ${HOST_IP} (timeout ${timeout}s)..."
    local deadline=$(( $(date +%s) + timeout ))
    until ssh "${SSH_OPTS[@]}" -o BatchMode=yes "${REMOTE_USER}@${HOST_IP}" true 2>/dev/null; do
        (( $(date +%s) < deadline )) \
            || die "SSH to ${HOST_IP} timed out. Check that key pair '${KEY_NAME}' matches ${SSH_KEY}.pub, or run: $0 allow-ip"
        sleep 10
    done
    log_info "Waiting for first-boot cloud-init on the host..."
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" "cloud-init status --wait >/dev/null || true"
    log_ok "Host ${HOST_IP} is reachable"
}

cmd_sync() {
    require_host
    local rsh
    rsh="ssh $(printf '%q ' "${SSH_OPTS[@]}")"
    log_info "Syncing x86/ → ${HOST_IP}:~/${REMOTE_DIR}/"
    rsync -az --delete \
        --exclude 'build/' --exclude 'host-ssh/config.generated' --exclude '__pycache__/' \
        -e "$rsh" --rsync-path "mkdir -p ~/${REMOTE_DIR} && rsync" \
        "${REPO_ROOT}/" "${REMOTE_USER}@${HOST_IP}:${REMOTE_DIR}/"
    log_ok "Synced"
}

remote_make() {
    local tty=()
    [[ -t 0 ]] && tty=(-t)
    # ${a[@]+...}: empty-array expansion trips 'set -u' on macOS bash 3.2
    ssh "${SSH_OPTS[@]}" ${tty[@]+"${tty[@]}"} "${REMOTE_USER}@${HOST_IP}" \
        "cd ~/${REMOTE_DIR} && make $*"
}

cmd_setup() {
    require_host
    wait_ssh
    cmd_sync
    log_info "Installing make and running 'make bootstrap' on the host..."
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" \
        "command -v make >/dev/null || { sudo apt-get -o DPkg::Lock::Timeout=600 update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq make; }"
    # bootstrap.sh exits non-zero after pinning a VirtualBox-compatible kernel
    # (make reports it as 2); if that is what happened, reboot into it and re-run.
    local rc=0
    remote_make bootstrap || rc=$?
    if (( rc == 2 )) && ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" \
            "test -f /etc/default/grub.d/99-lab-kernel.cfg && ! uname -r | grep -q '^6\.8\.'"; then
        log_info "Host kernel was pinned to 6.8 — rebooting the host (takes a few minutes on metal)..."
        ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" "sudo systemctl reboot" || true
        # Give the host time to actually go down before we probe, or wait_ssh
        # would briefly reconnect to the box as it is shutting down and return
        # early. Metal shutdown can take >30s.
        sleep 60
        wait_ssh 2400
        log_info "Running host kernel: $(ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" uname -r)"
        remote_make bootstrap
    elif (( rc != 0 )); then
        die "make bootstrap failed on the host (exit ${rc})"
    fi
    echo ""
    log_ok "Host ready. Next: $0 run up test"
}

cmd_run() {
    (( $# )) || die "Usage: $0 run <make-target>...  (e.g. run up test demo)"
    require_host
    cmd_sync
    # Long jobs (demo, episode, a seed sweep) used to run in the SSH session's
    # foreground, so a dropped connection ("Connection reset by peer") killed
    # them. Run them DETACHED on the host instead: 'setsid' puts the build in
    # its own session with no controlling terminal, so client disconnects send
    # it no SIGHUP, and its output goes to a file on the host rather than down
    # the (fragile) SSH pipe. We stream that file live; if the connection drops,
    # the job keeps running — reconnect and: $0 ssh 'tail -f ~/.ec2_lab_run.log'
    log_info "Running 'make $*' on the host (detached; survives SSH drops)..."
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" \
        "RUN_DIR=$(printf %q "$REMOTE_DIR") RUN_TARGET=$(printf %q "$*") bash -s" <<'REMOTE'
set -u
cd ~/"$RUN_DIR" || exit 1
log=~/.ec2_lab_run.log
rc=~/.ec2_lab_run.rc
rm -f "$rc"; : >"$log"
setsid bash -c "make $RUN_TARGET >\"$log\" 2>&1; echo \$? >\"$rc\"" </dev/null >/dev/null 2>&1 &
tail -f "$log" &
tpid=$!
while [ ! -f "$rc" ]; do sleep 2; done
sleep 1; kill "$tpid" 2>/dev/null || true
exit "$(cat "$rc")"
REMOTE
}

cmd_fetch_logs() {
    require_host
    local dest="${BUILD_DIR}/zeek-logs-aws"
    mkdir -p "$dest"
    rsync -az -e "ssh $(printf '%q ' "${SSH_OPTS[@]}")" \
        "${REMOTE_USER}@${HOST_IP}:${REMOTE_DIR}/build/zeek-logs/" "${dest}/"
    log_ok "Zeek logs copied to ${dest}/"
}

cmd_ssh() {
    require_host
    exec ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${HOST_IP}" "$@"
}

cmd_status() {
    INSTANCE_ID="$(instance_id)"
    if [[ -z "$INSTANCE_ID" ]]; then
        log_info "No instance tagged Name=${LAB_NAME} in ${AWS_REGION}."
        return 0
    fi
    aws --output table ec2 describe-instances --instance-ids "$INSTANCE_ID" \
        --query 'Reservations[0].Instances[0].{Id:InstanceId,State:State.Name,Type:InstanceType,IP:PublicIpAddress,AZ:Placement.AvailabilityZone,Launched:LaunchTime}'
}

cmd_allow_ip() {
    ensure_sg
}

cmd_stop() {
    require_instance
    aws ec2 stop-instances --instance-ids "$INSTANCE_ID" >/dev/null
    log_info "Stopping ${INSTANCE_ID}..."
    aws ec2 wait instance-stopped --instance-ids "$INSTANCE_ID"
    log_ok "Stopped. You are now billed only for the ${ROOT_GB} GB volume."
}

cmd_start() {
    require_instance
    ensure_sg
    aws ec2 start-instances --instance-ids "$INSTANCE_ID" >/dev/null
    wait_running
    log_info "VMs inside are powered off after a host stop; run: $0 run up"
}

cmd_terminate() {
    require_instance
    if [[ "${FORCE:-0}" != "1" ]]; then
        local reply
        read -r -p "Terminate ${INSTANCE_ID} and delete its root volume? Type the instance id to confirm: " reply
        [[ "$reply" == "$INSTANCE_ID" ]] || die "Aborted."
    fi
    aws ec2 terminate-instances --instance-ids "$INSTANCE_ID" >/dev/null
    log_info "Terminating ${INSTANCE_ID}..."
    aws ec2 wait instance-terminated --instance-ids "$INSTANCE_ID"
    log_ok "Terminated. Key pair '${KEY_NAME}' and security group '${SG_NAME}' are kept for reuse."
}

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

CMD="${1:-}"
[[ -n "$CMD" ]] || usage 1
shift
case "$CMD" in
    -h|--help|help) usage 0 ;;
esac

preflight
case "$CMD" in
    up)         cmd_launch; cmd_setup ;;
    launch)     cmd_launch ;;
    setup)      cmd_setup ;;
    sync)       cmd_sync ;;
    run)        cmd_run "$@" ;;
    fetch-logs) cmd_fetch_logs ;;
    ssh)        cmd_ssh "$@" ;;
    status)     cmd_status ;;
    allow-ip)   cmd_allow_ip ;;
    stop)       cmd_stop ;;
    start)      cmd_start ;;
    terminate)  cmd_terminate ;;
    *)          log_error "Unknown command: ${CMD}"; usage 1 ;;
esac
