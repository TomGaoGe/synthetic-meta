"""Round-trip and shape checks for the encoding and windowing layers.

Run with: python -m tests.test_roundtrip   (from stan/)

These are the tests that would have caught the encode/decode drift in the
upstream ``NetflowFormatTransformer``: reversed IP octets, mismatched port
scaling, and protocol/direction one-hots decoded as class indices.
"""

import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from stanlab.config import Config  # noqa: E402
from stanlab.encoding import (  # noqa: E402
    BASE_DIM, BENIGN, NetflowEncoder, port_to_class,
)
from stanlab.windowing import build_window_rows, write_windowed_csv  # noqa: E402

ANCHOR = "10.1.2.3"
# A benign majority plus three tactics, so the fitted label block has width 4.
TACTICS = [BENIGN, "Credential Access", "Reconnaissance", "Exfiltration"]
FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}  {detail}")
        FAILURES.append(name)


def make_flows(n=1000, seed=0):
    """Synthetic canonical flows with both directions and all three protocols."""
    rng = np.random.default_rng(seed)
    outbound = rng.random(n) < 0.6
    remote = [f"{rng.integers(1,254)}.{rng.integers(0,256)}.{rng.integers(0,256)}.{rng.integers(1,254)}"
              for _ in range(n)]
    local_port = rng.integers(1024, 65535, n)
    remote_port = rng.choice([80, 443, 53, 22, 8080, 44321], n)
    return pd.DataFrame({
        "ts": np.cumsum(rng.exponential(2.0, n)) + 1_700_000_000,
        "src_ip": np.where(outbound, ANCHOR, remote),
        "dst_ip": np.where(outbound, remote, ANCHOR),
        "src_port": np.where(outbound, local_port, remote_port),
        "dst_port": np.where(outbound, remote_port, local_port),
        "proto": rng.choice(["tcp", "udp", "icmp"], n, p=[0.7, 0.25, 0.05]),
        "duration": rng.exponential(1.5, n),
        "bytes": rng.integers(1, 500_000, n),
        "pkts": rng.integers(1, 2000, n),
        "label": rng.choice(TACTICS, n, p=[0.4, 0.35, 0.2, 0.05]),
    })


def test_roundtrip():
    print("\nencode -> decode round trip")
    flows = make_flows()
    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    feats, _ = encoder.encode(flows)
    back = encoder.decode(feats, start_ts=flows["ts"].iloc[0], seed=0)

    check("feature array shape", feats.shape == (len(flows), encoder.dim), str(feats.shape))
    check("all features within [0,1]", bool(((feats >= 0) & (feats <= 1)).all()),
          f"min={feats.min():.3f} max={feats.max():.3f}")

    # Protocol: icmp normalizes to 'other', everything else must survive exactly.
    expected_proto = flows["proto"].replace({"icmp": "other"})
    check("protocol preserved", bool((back["proto"].to_numpy() == expected_proto.to_numpy()).all()),
          f"{back['proto'].value_counts().to_dict()} vs {expected_proto.value_counts().to_dict()}")
    check("udp survives the round trip", "udp" in set(back["proto"]))

    # Direction: which side the anchor sits on must not flip.
    orig_out = (flows["src_ip"] == ANCHOR).to_numpy()
    back_out = (back["src_ip"] == ANCHOR).to_numpy()
    check("direction preserved", bool((orig_out == back_out).all()),
          f"{int((orig_out != back_out).sum())} flipped")

    # IP octets: the classic reversal bug.
    orig_remote = np.where(orig_out, flows["dst_ip"], flows["src_ip"])
    back_remote = np.where(back_out, back["dst_ip"], back["src_ip"])
    check("remote IP preserved (not byte-reversed)", bool((orig_remote == back_remote).all()),
          f"e.g. {orig_remote[0]} -> {back_remote[0]}")
    octets = np.array([[int(o) for o in ip.split(".")] for ip in back_remote])
    check("every octet <= 255", bool((octets <= 255).all()), f"max={octets.max()}")

    # Ports land in the right bucket (exact below 1024, same 100-block above).
    orig_local = np.where(orig_out, flows["src_port"], flows["dst_port"])
    back_local = np.where(back_out, back["src_port"], back["dst_port"])
    check("local port in the right bucket",
          bool((port_to_class(orig_local) == port_to_class(back_local)).all()))
    orig_remote_p = np.where(orig_out, flows["dst_port"], flows["src_port"])
    back_remote_p = np.where(back_out, back["dst_port"], back["src_port"])
    check("well-known remote ports exact",
          bool((orig_remote_p[orig_remote_p < 1024] == back_remote_p[orig_remote_p < 1024]).all()))

    # Continuous columns survive log/scale round tripping.
    rel_bytes = np.abs(back["bytes"] - flows["bytes"]) / flows["bytes"]
    check("bytes within 1%", bool((rel_bytes < 0.01).all()), f"max rel err {rel_bytes.max():.4f}")
    rel_pkts = np.abs(back["pkts"] - flows["pkts"]) / flows["pkts"]
    check("pkts within 1%", bool((rel_pkts < 0.01).all()), f"max rel err {rel_pkts.max():.4f}")
    # Values above the fitted quantile cap are clipped by design, so only the
    # unclipped mass is expected to round-trip exactly.
    dur_err = np.abs(back["duration"] - flows["duration"])
    unclipped = flows["duration"].to_numpy() <= encoder.dur_max
    check("duration within 1ms (unclipped)", bool((dur_err[unclipped] < 1e-3).all()),
          f"max abs err {dur_err[unclipped].max():.6f}")
    check("duration clipping under 0.5%", unclipped.mean() > 0.995, f"{(~unclipped).sum()} clipped")

    orig_gaps = flows["ts"].diff().fillna(0.0).to_numpy()
    back_gaps = back["ts"].diff().fillna(0.0).to_numpy()
    unclipped_gap = orig_gaps <= encoder.gap_max
    check("inter-arrival gaps within 10ms (unclipped)",
          bool((np.abs(orig_gaps - back_gaps)[unclipped_gap] < 1e-2).all()),
          f"max abs err {np.abs(orig_gaps - back_gaps)[unclipped_gap].max():.6f}")


def test_targets():
    print("\ntarget encoding (integer class ids for the softmax heads)")
    flows = make_flows(200, seed=1)
    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    feats, _ = encoder.encode(flows)
    targets = encoder.encode_targets(feats)

    check("port classes are integers in range",
          bool((targets[:, 5] % 1 == 0).all() and (targets[:, 5] < 1670).all() and (targets[:, 5] >= 0).all()))
    check("octet classes are integers in range",
          bool((targets[:, 7:11] % 1 == 0).all() and (targets[:, 7:11] < 256).all()))
    check("continuous columns untouched", bool(np.allclose(targets[:, 0:5], feats[:, 0:5])))
    check("one-hot groups untouched", bool(np.allclose(targets[:, 11:], feats[:, 11:])))
    check("direction is still one-hot", bool((targets[:, 11:13].sum(axis=1) == 1).all()))
    check("protocol is still one-hot", bool((targets[:, 13:16].sum(axis=1) == 1).all()))
    check("label is still one-hot",
          bool((targets[:, encoder.col_label].sum(axis=1) == 1).all()))


def test_labels():
    """The class label is a modelled one-hot column, fitted per dataset."""
    print("\nlabel column")
    flows = make_flows(500, seed=11)
    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)

    check("vocabulary covers every observed label",
          set(encoder.labels) == set(TACTICS), str(encoder.labels))
    check("BENIGN is pinned to index 0", encoder.labels[0] == BENIGN, encoder.labels[0])
    check("remaining labels are sorted", encoder.labels[1:] == sorted(encoder.labels[1:]))
    check("width is BASE_DIM + n_labels", encoder.dim == BASE_DIM + len(TACTICS),
          f"{encoder.dim} vs {BASE_DIM + len(TACTICS)}")
    check("label block sits after the core",
          encoder.label_columns == list(range(BASE_DIM, BASE_DIM + len(TACTICS))))

    feats, _ = encoder.encode(flows)
    block = feats[:, encoder.col_label]
    check("label block is exactly one-hot",
          bool((block.sum(axis=1) == 1).all() and np.isin(block, (0.0, 1.0)).all()))

    back = encoder.decode(feats, start_ts=flows["ts"].iloc[0], seed=0)
    check("label survives the round trip",
          bool((back["label"].to_numpy() == flows["label"].to_numpy()).all()),
          f"{int((back['label'].to_numpy() != flows['label'].to_numpy()).sum())} differ")
    check("class balance is preserved",
          back["label"].value_counts().to_dict() == flows["label"].value_counts().to_dict())

    # A tactic the training slice never saw has no column; it must fall back to
    # BENIGN rather than land in some other tactic's column.
    unseen = flows.copy()
    unseen["label"] = "Lateral Movement"
    idx = encoder.label_indices(unseen["label"])
    check("unknown labels fall back to BENIGN", bool((idx == 0).all()))
    check("encoding an unknown label stays one-hot",
          bool((encoder.encode(unseen)[0][:, encoder.col_label].sum(axis=1) == 1).all()))


def test_model_layout():
    """config/stan.yaml carries the core; the encoder contributes the label block."""
    print("\nmodel layout")
    encoder = NetflowEncoder.fit(make_flows(200, seed=12), anchor_ip=ANCHOR)
    core = Config.load().model_kwargs()
    kwargs = Config.load().model_kwargs(encoder)

    check("dim_in matches the encoder", kwargs["dim_in"] == encoder.dim,
          f"{kwargs['dim_in']} vs {encoder.dim}")
    check("label block is a discrete one-hot group",
          encoder.label_columns in kwargs["discrete_columns"], str(kwargs["discrete_columns"]))
    check("every column has a head",
          set(kwargs["execute_order"]) == set(core["execute_order"]) | {BASE_DIM})

    # The mask is progressive, so a column can only condition on columns that
    # come before it. The whole point of modelling the label is that port,
    # protocol and volume are drawn given it.
    order = kwargs["execute_order"]
    at = order.index(BASE_DIM)
    check("label is generated after hour-of-day", order.index(0) < at, f"position {at}")
    check("label is generated before port, protocol and volume",
          all(at < order.index(c) for c in (5, 6, 13, 2, 3, 4)), f"position {at}")

    # Constructing the synthesizer is the real check that the layout is
    # self-consistent: it raises on any column that is neither continuous nor
    # discrete, and builds one head per entry in execute_order.
    from stanlab.model import STANSynthesizer
    stan = STANSynthesizer(dim_window=5, arch_mode="B", **kwargs)
    check("synthesizer builds one head per column",
          len(stan.models) == len(order), f"{len(stan.models)} vs {len(order)}")
    check("label head has one output per class",
          stan.categorical_columns_dim[BASE_DIM] == encoder.n_labels)

    # A layout that constructs but cannot run is the failure mode here: upstream
    # hardcoded the decoder's input width to 96 (= 16 * 6), which is only right
    # for a 16-feature vector with a 5-row window. Push one real batch through
    # every head at the fitted width — that is the check the shape bug needed.
    import torch
    batch = torch.rand(4, 6, encoder.dim)
    for col in order:
        target = stan._get_variable_i(torch.rand(4, encoder.dim), col)
        loss = float(stan.models[col].loss(batch, target, bin_type=True).mean())
        if not np.isfinite(loss):
            check(f"forward pass for column {col}", False, f"loss={loss}")
            break
    else:
        check(f"every head runs a forward pass at dim_in={encoder.dim}", True)


def test_hour_matches_timestamps():
    """The generated hour must agree with the timestamp decode gives the flow.

    Time is encoded twice — hour of day (column 0) and inter-arrival gap
    (column 1) — and decode rebuilds timestamps from the gaps alone. Drawing
    the hour independently, as upstream's `sample` did, gave each flow an hour
    contradicting its own timestamp. This is a property check on the sampler's
    clock, so it uses untrained models: no checkpoint is needed to verify that
    the two views of time are derived from the same quantity.
    """
    print("\nhour-of-day agrees with decoded timestamps")
    from stanlab.model import STANSynthesizer

    flows = make_flows(300, seed=21)
    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    stan = STANSynthesizer(dim_window=5, arch_mode="B",
                           **Config.load().model_kwargs(encoder))

    start_ts = float(flows["ts"].iloc[0])
    start_hour = (start_ts % 86400.0) / 3600.0
    feats = stan.sample(120, gap_fn=encoder.gap_to_seconds, start_hour=start_hour)

    drawn = np.rint(np.clip(feats[:, 0], 0, 1) * 24).astype(int) % 24
    decoded = pd.to_datetime(
        encoder.decode(feats, start_ts=start_ts, seed=0)["ts"], unit="s").dt.hour.to_numpy()

    # Exact for most flows; off by one bucket where a gap crosses the hour
    # boundary after the hour column was written (see _sample_rows).
    off = np.abs(((drawn - decoded + 12) % 24) - 12)
    check("first flow starts at the requested hour", drawn[0] == int(start_hour) % 24,
          f"{drawn[0]} vs {int(start_hour) % 24}")
    check("hour agrees with the timestamp for >90% of flows",
          float((off == 0).mean()) > 0.9, f"{100*(off==0).mean():.0f}% exact")
    check("no flow is off by more than one hour bucket", int(off.max()) <= 1,
          f"max {int(off.max())}")


def test_support_penalty():
    """Mixture mass outside [0, 1] must cost something.

    The binned likelihood is evaluated only at observed targets, so a component
    that drifts out of the feature range is free under it. The sampler then
    rejects those draws and retries — truncation, which shifts the mass back
    inward and distorts exactly the features that pile against a boundary.
    """
    print("\nout-of-support penalty")
    import torch
    from stanlab.model.nets import MixtureDensityNetwork

    torch.manual_seed(0)
    net = MixtureDensityNetwork(dim_in=8, dim_out=1, n_components=2, support_penalty=1.0)

    class Pi:  # stand-in for OneHotCategorical: only .probs is used
        def __init__(self, p): self.probs = p

    inside = torch.distributions.Normal(torch.tensor([[[0.5]]]), torch.tensor([[[0.02]]]))
    outside = torch.distributions.Normal(torch.tensor([[[-0.5]]]), torch.tensor([[[0.02]]]))
    one = Pi(torch.tensor([[1.0]]))

    check("a component inside [0,1] has ~no out-of-support mass",
          float(net.out_of_support_mass(one, inside)) < 1e-6,
          f"{float(net.out_of_support_mass(one, inside)):.4f}")
    check("a component centred outside [0,1] is ~all out-of-support",
          float(net.out_of_support_mass(one, outside)) > 0.99,
          f"{float(net.out_of_support_mass(one, outside)):.4f}")

    straddling = torch.distributions.Normal(torch.tensor([[[0.0]]]), torch.tensor([[[0.2]]]))
    check("a component straddling zero is ~half out-of-support",
          abs(float(net.out_of_support_mass(one, straddling)) - 0.5) < 0.02,
          f"{float(net.out_of_support_mass(one, straddling)):.4f}")

    # The penalty must actually reach the loss, and must not disturb a model
    # that is already inside the range.
    y = torch.tensor([[0.5]])
    off = MixtureDensityNetwork(dim_in=8, dim_out=1, n_components=2, support_penalty=0.0)
    check("penalty raises the loss for an out-of-range mixture",
          float(net.bin_loss(one, outside, y)) > float(off.bin_loss(one, outside, y)) + 0.9)
    check("penalty leaves an in-range mixture alone",
          abs(float(net.bin_loss(one, inside, y)) - float(off.bin_loss(one, inside, y))) < 1e-5)
    check("support_penalty=0 reproduces upstream", off.support_penalty == 0.0)


def test_overlay_containment():
    """The overlay must land inside the primary window when it can fit.

    Median-to-median centring can still hang the secondary off one end when the
    two spans are comparable, and traffic at one end is concatenated rather than
    interleaved -- which is the entire point of the overlay.
    """
    print("\noverlay containment")
    from stanlab.overlay import align_onto

    day = 86400.0
    base = 1_700_000_000.0
    # Primary spans 6 days; secondary spans 4 and sits 200 days earlier, offset
    # within its own window so the medians do not line up with the spans.
    primary = make_flows(300, seed=31)
    primary["ts"] = np.linspace(base, base + 6 * day, 300)
    secondary = make_flows(200, seed=32)
    secondary["ts"] = np.linspace(base - 200 * day, base - 196 * day, 200)
    # Skew the secondary's median toward its end.
    secondary.loc[secondary.index[:150], "ts"] = np.linspace(
        base - 197.5 * day, base - 196 * day, 150)
    secondary = secondary.sort_values("ts").reset_index(drop=True)

    merged, report = align_onto(primary, secondary, snap="day")
    check("secondary lands inside the primary window",
          report["secondary_inside_primary_window"],
          f"{report['secondary_span_after_shift']} vs {report['primary_span']}")
    check("shift is a whole number of days", report["shift_days"] % 1 == 0,
          str(report["shift_days"]))
    check("hour-of-day is preserved", report["hour_of_day_preserved"])
    check("no rows lost", len(merged) == len(primary) + len(secondary))
    check("merged frame is sorted by ts", merged["ts"].is_monotonic_increasing)

    # The two classes must actually alternate, not sit end to end.
    merged["mal"] = merged["label"].ne("none")
    primary_ids = set(map(id, primary.index))  # noqa: F841 - clarity only
    switches = int((merged["mal"].to_numpy()[1:] != merged["mal"].to_numpy()[:-1]).sum())
    check("a secondary that fits does not simply sit at one end", switches > 1,
          f"{switches} class switches")

    # A secondary too long to fit must still merge, and still warn via the flag.
    long_secondary = secondary.copy()
    long_secondary["ts"] = np.linspace(base - 200 * day, base - 190 * day, len(secondary))
    _, long_report = align_onto(primary, long_secondary, snap="day")
    check("an oversized secondary reports that it does not fit",
          not long_report["secondary_inside_primary_window"])


def test_windowing():
    print("\nwindowing")
    window = 5
    DIM = BASE_DIM  # any fixed width; windowing does not care how wide a flow is
    feats = np.arange(10 * DIM, dtype=float).reshape(10, DIM)
    targets = feats * 100
    rows = build_window_rows(feats, targets, window)

    check("row width is (window+2)*dim", rows.shape == (10, (window + 2) * DIM), str(rows.shape))
    check("first row is zero-padded", bool((rows[0, : window * DIM] == 0).all()))
    check("current flow sits in the last context block",
          bool(np.allclose(rows[0, window * DIM : (window + 1) * DIM], feats[0])))
    check("target is the trailing block",
          bool(np.allclose(rows[7, (window + 1) * DIM :], targets[7])))
    check("row 7 context is flows 2..7",
          bool(np.allclose(rows[7, : (window + 1) * DIM], feats[2:8].reshape(-1))))

    # Chunked writing must match a single pass, and must not lose a row.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "train.csv"
        n = write_windowed_csv(feats, targets, path, window=window, chunk_rows=3)
        check("wrote one row per flow", n == len(feats), f"{n} vs {len(feats)}")
        loaded = pd.read_csv(path, header=None)
        check("file has no header consumed", len(loaded) == len(feats), f"{len(loaded)} rows")
        check("chunked == single pass", bool(np.allclose(loaded.to_numpy(), rows, rtol=1e-5)))


def test_gap_resolution():
    """The gap is log-scaled, so a fixed bin covers a constant ratio.

    Under the linear scaling this replaced, the bin_loss window of 0.0025
    normalized units spanned 0.0025 * gap_max seconds, which on real data put
    94% of gaps into a single indistinguishable bin.
    """
    print("\ngap log-scaling")
    BIN = 1.0 / 200 / 2.0
    rng = np.random.default_rng(7)
    # Gaps spanning six orders of magnitude, as real traffic does.
    gaps = np.concatenate([rng.exponential(0.05, 900), rng.exponential(3000.0, 100)])
    flows = make_flows(1000, seed=3)
    flows["ts"] = np.cumsum(gaps) + 1_700_000_000

    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    feats, _ = encoder.encode(flows)
    back = encoder.decode(feats, start_ts=flows["ts"].iloc[0], seed=0)

    orig = np.diff(flows["ts"].to_numpy())
    got = np.diff(back["ts"].to_numpy())
    unclipped = orig <= encoder.gap_max
    rel = np.abs(got - orig)[unclipped] / np.maximum(orig[unclipped], 1e-9)
    check("short gaps survive (median rel err < 1%)", float(np.median(rel)) < 0.01,
          f"median rel err {np.median(rel):.2e}")

    # One bin must cover a ratio, not a fixed number of seconds.
    ratio = float(np.exp(BIN * encoder.log_gap_max))
    check("one bin is a constant ratio, not constant seconds", ratio < 1.2, f"{ratio:.4f}x")
    linear_bin_seconds = BIN * encoder.gap_max
    log_first_bin = float(np.expm1(BIN * encoder.log_gap_max))
    check("first bin much narrower than under linear scaling",
          log_first_bin < linear_bin_seconds / 10,
          f"log {log_first_bin:.4f}s vs linear {linear_bin_seconds:.1f}s")

    check("gap_to_seconds matches decode", abs(encoder.gap_to_seconds(feats[5, 1]) - got[4]) < 1e-6)


def test_heavy_tailed_columns_are_log_scaled():
    """Every heavy-tailed continuous column must use a log scale.

    The binned likelihood in nets.py resolves +/-0.0025 normalized units. Under a
    linear scale that is a fixed number of seconds, so any column whose typical
    value is smaller than one bin collapses into a single target. This caught
    `duration` after the same bug had been fixed on `gap`.
    """
    print("\nheavy-tailed columns use log scaling")
    BIN = 1.0 / 200 / 2.0
    rng = np.random.default_rng(11)
    flows = make_flows(1500, seed=5)
    # Sub-second typical values with a long tail, as real flow data has.
    flows["duration"] = np.concatenate([rng.exponential(0.03, 1400), rng.exponential(8.0, 100)])
    flows["ts"] = np.cumsum(np.concatenate([
        rng.exponential(0.05, 1400), rng.exponential(2000.0, 100)])) + 1_700_000_000
    flows = flows.sort_values("ts").reset_index(drop=True)

    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    feats, _ = encoder.encode(flows)
    back = encoder.decode(feats, start_ts=flows["ts"].iloc[0], seed=0)

    for name, col, raw, cap, logcap in [
        ("duration", 4, flows["duration"].to_numpy(), encoder.dur_max, encoder.log_dur_max),
    ]:
        linear_bin = BIN * cap
        log_bin = float(np.expm1(BIN * logcap))
        check(f"{name}: first bin narrower than linear would give",
              log_bin < linear_bin / 3, f"log {log_bin:.5f}s vs linear {linear_bin:.5f}s")
        share = float((raw < log_bin).mean())
        check(f"{name}: under half the mass in the first bin", share < 0.5, f"{share:.1%}")
        unclipped = raw <= cap
        rel = np.abs(back[name].to_numpy() - raw)[unclipped] / np.maximum(raw[unclipped], 1e-9)
        check(f"{name}: median relative error < 1%", float(np.median(rel)) < 0.01,
              f"{np.median(rel):.2e}")


def test_port_vocab():
    """Decode draws from the observed within-bucket port distribution."""
    print("\nport vocabulary")
    flows = make_flows(2000, seed=4)
    # 4848 is a service port above 1024: bucketing alone would smear it over
    # 100 ports. 90% of destinations use it.
    rng = np.random.default_rng(0)
    dominant = rng.random(len(flows)) < 0.9
    outbound = flows["src_ip"] == ANCHOR
    flows.loc[dominant & outbound, "dst_port"] = 4848
    flows.loc[dominant & ~outbound, "src_port"] = 4848

    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    check("vocab records the bucket", int(port_to_class(4848)) in encoder.port_vocab,
          f"classes: {sorted(encoder.port_vocab)[:5]}")

    feats, _ = encoder.encode(flows)
    back = encoder.decode(feats, seed=0)
    back_out = (back["src_ip"] == ANCHOR).to_numpy()
    remote_port = np.where(back_out, back["dst_port"], back["src_port"])

    got = (remote_port == 4848).mean()
    want = (np.where(outbound, flows["dst_port"], flows["src_port"]) == 4848).mean()
    check("dominant service port keeps its share", abs(got - want) < 0.05,
          f"real {want:.3f} vs decoded {got:.3f}")
    check("no ports invented outside the real set",
          set(remote_port).issubset(set(flows["src_port"]) | set(flows["dst_port"])))


def test_persistence():
    print("\nencoding.json persistence")
    flows = make_flows(100, seed=2)
    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    feats, _ = encoder.encode(flows)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "encoding.json"
        encoder.to_json(path)
        reloaded = NetflowEncoder.from_json(path)
    check("anchor IP survives", reloaded.anchor_ip == ANCHOR)
    check("decode is identical after reload",
          reloaded.decode(feats, seed=0).equals(encoder.decode(feats, seed=0)))


def test_attack_memory():
    """Derived attack-memory columns: causal, and one computation for both paths.

    They are recomputed at sample time from generated rows, so the check that
    matters is that the sampler's incremental path reproduces what encode()
    wrote for the same flows — the same failure class as the upstream
    encode/decode drift.
    """
    print("\nattack memory")
    from stanlab.encoding import AttackMemory, MEMORY_FEATURES
    from stanlab.model import STANSynthesizer

    flows = make_flows(400, seed=31)
    plain = NetflowEncoder.fit(flows, anchor_ip=ANCHOR)
    encoder = NetflowEncoder.fit(flows, anchor_ip=ANCHOR, memory=True)
    feats, _ = encoder.encode(flows)
    cols = encoder.memory_columns

    check("memory adds exactly its columns after the label block",
          encoder.dim == plain.dim + len(MEMORY_FEATURES)
          and cols == list(range(BASE_DIM + encoder.n_labels, encoder.dim)), str(cols))
    check("memory values lie in [0, 1]", bool(((feats[:, cols] >= 0) & (feats[:, cols] <= 1)).all()))
    check("the core and label columns are unchanged by memory",
          np.allclose(feats[:, :plain.dim], plain.encode(flows)[0]))
    check("first flow has no history: saturated gap, zero count",
          np.allclose(feats[0, cols], [1.0, 0.0]), str(feats[0, cols]))

    # Causal: a row's memory must not see its own label (that is the target).
    flipped = flows.copy()
    t = 200
    flipped.loc[t, "label"] = BENIGN if flows.loc[t, "label"] != BENIGN else "Reconnaissance"
    ff, _ = encoder.encode(flipped)
    check("row t's memory ignores row t's label", np.allclose(ff[t, cols], feats[t, cols]))
    check("row t+1's memory does see it", not np.allclose(ff[t + 1, cols], feats[t + 1, cols]))

    # The sampler observes (elapsed seconds, argmax of the label block); replay
    # that on the encoded rows and it must reproduce encode()'s columns.
    tracker, ts0 = encoder.memory_tracker(), float(flows["ts"].iloc[0])
    replay = []
    for i in range(len(feats)):
        replay.append(tracker.features())
        tracker.observe(float(flows["ts"].iloc[i]) - ts0,
                        int(np.argmax(feats[i, encoder.col_label])) != 0)
    check("sampler-style replay matches encode()", np.allclose(np.array(replay), feats[:, cols]))

    kwargs = Config.load().model_kwargs(encoder)
    check("memory columns get no head", not set(cols) & set(kwargs["execute_order"]))
    stan = STANSynthesizer(dim_window=5, arch_mode="B", **kwargs)
    first = stan.models[kwargs["execute_order"][0]]
    check("memory is visible to the first head", bool(first.mask[-1, cols].all()))

    start_ts = float(flows["ts"].iloc[0])
    gen = stan.sample(150, gap_fn=encoder.gap_to_seconds, start_hour=(start_ts % 86400) / 3600,
                      memory=encoder.memory_tracker(), label_columns=encoder.label_columns)
    decoded = encoder.decode(gen, start_ts=start_ts, seed=0)
    check("decode ignores the memory columns", len(decoded) == 150)
    again, _ = encoder.encode(decoded)
    check("generated memory equals memory recomputed from the generated flows",
          np.allclose(gen[:, cols], again[:, cols], atol=1e-5),
          f"max diff {np.abs(gen[:, cols] - again[:, cols]).max():.2e}")

    check("encodings without memory keep their width", plain.memory_columns == []
          and plain.memory_tracker() is None and plain.dim == BASE_DIM + plain.n_labels)


def test_netshare_frames():
    """Canonical <-> NetShare CSV layout is lossless for the fields it carries."""
    print("\nnetshare export/import frames")
    from stanlab.baselines.netshare import (build_config, from_netshare_frame,
                                            to_netshare_frame)
    flows = make_flows(300, seed=41)
    flows = flows[flows["src_ip"] == ANCHOR].reset_index(drop=True)   # anchor_mode=source
    flows["proto"] = flows["proto"].map(lambda p: p if p in ("tcp", "udp") else "other")
    frame = to_netshare_frame(flows, window=20, anchor=ANCHOR)
    back = from_netshare_frame(frame, ANCHOR)
    ref = flows.sort_values("ts", kind="stable").reset_index(drop=True)
    for col in ("src_ip", "dst_ip", "src_port", "dst_port", "proto", "pkts", "bytes", "label"):
        check(f"{col} round-trips", (back[col].astype(str) == ref[col].astype(str)).all())
    check("ts round-trips to the microsecond", np.allclose(back["ts"], ref["ts"], atol=1e-6))
    check("duration round-trips", np.allclose(back["duration"], ref["duration"]))
    sizes = frame.groupby(["dstip", "win"]).size()
    check("no series is longer than the window", int(sizes.max()) <= 20, str(sizes.max()))
    config = build_config("/tmp/raw.csv", frame, window=20, epochs=1)
    from stanlab.baselines.netshare import epochs_for
    from stanlab.baselines.netshare import batch_size_for
    check("a small trace gets a batch it can fill (the loader drops partial batches)",
          batch_size_for(63) == 63 and batch_size_for(4375) == 100)
    check("step budget counts whole batches: 1/epoch -> 10000 epochs, 43/epoch -> 233",
          epochs_for(63, 10_000) == 10_000 and epochs_for(4375, 10_000) == 233,
          f"{epochs_for(63, 10_000)}, {epochs_for(4375, 10_000)}")
    ts_cols = {c["column"] for c in config["pre_post_processor"]["config"]["timeseries"]}
    check("label and ports are series columns, not metadata",
          {"label", "srcport", "dstport"} <= ts_cols)
    meta_cols = {c["column"] for c in config["pre_post_processor"]["config"]["metadata"]}
    check("the anchor is not generated", "srcip" not in frame and meta_cols == {"dstip", "win"})
    try:
        to_netshare_frame(make_flows(50, seed=42), window=20, anchor=ANCHOR)
        check("inbound flows are rejected", False)
    except ValueError:
        check("inbound flows are rejected", True)


if __name__ == "__main__":
    test_roundtrip()
    test_targets()
    test_labels()
    test_model_layout()
    test_hour_matches_timestamps()
    test_support_penalty()
    test_overlay_containment()
    test_windowing()
    test_gap_resolution()
    test_heavy_tailed_columns_are_log_scaled()
    test_port_vocab()
    test_persistence()
    test_attack_memory()
    test_netshare_frames()
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILED: {', '.join(FAILURES)}")
        sys.exit(1)
    print("All checks passed.")
