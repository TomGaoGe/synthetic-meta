#!/usr/bin/env python3
"""Render cloud-init templates for a given VM using lab.yaml as the source of truth."""

import argparse
import os
import sys
import uuid
from pathlib import Path

import yaml
from jinja2 import Environment, FileSystemLoader


def load_config(repo_root: Path) -> dict:
    config_path = repo_root / "config" / "lab.yaml"
    with open(config_path) as f:
        return yaml.safe_load(f)["lab"]


def load_vm_overrides(repo_root: Path, vm_name: str) -> dict:
    override_path = repo_root / "config" / "vm" / f"{vm_name}.yaml"
    if override_path.exists():
        with open(override_path) as f:
            data = yaml.safe_load(f)
            return data if isinstance(data, dict) else {}
    return {}


def resolve_ssh_key(path_str: str) -> str:
    expanded = os.path.expanduser(path_str)
    if not os.path.isfile(expanded):
        print(f"ERROR: SSH public key not found at {expanded}", file=sys.stderr)
        sys.exit(1)
    with open(expanded) as f:
        return f.read().strip()


def build_template_vars(lab: dict, vm_name: str, overrides: dict) -> dict:
    defaults = lab["defaults"]
    vm = lab["vms"][vm_name]
    networks = lab["networks"]
    cloud_init = dict(defaults.get("cloud_init") or {})
    # Per-VM cloud_init overrides (e.g. router needs package_update: true)
    cloud_init.update(vm.get("cloud_init") or {})

    cpu = overrides.get("cpu", vm.get("cpu", defaults["cpu"]))
    memory = overrides.get("memory", vm.get("memory", defaults["memory"]))
    disk = overrides.get("disk", vm.get("disk", defaults["disk"]))

    packages = list(defaults.get("packages", []))
    packages_extra = vm.get("packages_extra", [])

    ssh_key = resolve_ssh_key(defaults["user"]["ssh_public_key_path"])

    mgmt_mac = None
    lab_interfaces = []
    for iface in vm["interfaces"]:
        net_name = iface["network"]
        if net_name == "mgmt":
            mgmt_mac = iface["mac"]
            continue
        net_def = networks[net_name]
        lab_iface = {
            "name": net_name,
            "mac": iface["mac"],
            "ip": iface["ip"],
            "routes": [],
        }
        for route in vm.get("routes", []):
            lab_iface["routes"].append(route)
        lab_interfaces.append(lab_iface)

    # De-duplicate routes across interfaces: assign routes only to the first
    # lab interface to avoid duplicate route entries in netplan.  For the router
    # (which has two lab interfaces and typically no external routes) this keeps
    # things clean.  For client/server with a single lab NIC nothing changes.
    if len(lab_interfaces) == 1:
        pass  # routes already on the single interface
    else:
        # Router: no default route needed, clear routes on all lab interfaces
        for li in lab_interfaces:
            li["routes"] = []

    return {
        "hostname": vm.get("hostname", vm_name),
        "domain": lab.get("domain", "lab.local"),
        "instance_id": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{vm_name}.{lab['name']}")),
        "user_name": defaults["user"]["name"],
        "user_shell": defaults["user"].get("shell", "/bin/bash"),
        "ssh_public_key": ssh_key,
        "packages": packages,
        "packages_extra": packages_extra,
        "ip_forwarding": vm.get("ip_forwarding", False),
        "mgmt_mac": mgmt_mac,
        "lab_interfaces": lab_interfaces,
        "cpu": cpu,
        "memory": memory,
        "disk": disk,
        "package_update": bool(cloud_init.get("package_update", False)),
        "package_upgrade": bool(cloud_init.get("package_upgrade", False)),
        "reboot_after_provision": bool(cloud_init.get("reboot_after_provision", False)),
    }


def render(repo_root: Path, vm_name: str, output_dir: Path):
    lab = load_config(repo_root)
    overrides = load_vm_overrides(repo_root, vm_name)
    template_vars = build_template_vars(lab, vm_name, overrides)

    env = Environment(
        loader=FileSystemLoader(str(repo_root / "cloud-init" / "templates")),
        keep_trailing_newline=True,
    )

    output_dir.mkdir(parents=True, exist_ok=True)

    for tmpl_name, out_name in [
        ("user-data.j2", "user-data"),
        ("meta-data.j2", "meta-data"),
        ("network-config.j2", "network-config"),
    ]:
        tmpl = env.get_template(tmpl_name)
        rendered = tmpl.render(**template_vars)
        out_path = output_dir / out_name
        out_path.write_text(rendered)
        print(f"  Rendered {out_path}")


def main():
    parser = argparse.ArgumentParser(description="Render cloud-init for a VM")
    parser.add_argument("vm_name", help="VM name (client, router, server)")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root directory",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Output directory (default: build/<vm_name>/)",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root)
    output_dir = Path(args.output_dir) if args.output_dir else repo_root / "build" / args.vm_name
    render(repo_root, args.vm_name, output_dir)


if __name__ == "__main__":
    main()
