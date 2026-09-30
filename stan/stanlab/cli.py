"""Command-line entry point: ``python -m stanlab <command>``."""

import argparse
import logging
import sys

from stanlab import datasets, generate, preprocess, synthesize, traces, train, visualize
from stanlab.config import Config
from stanlab.paths import (FIGURES_DIR, GENERATED_DIR, PREPARED_DIR, RUNS_DIR,
                           NETSHARE_DIR, NETSHARE_TRACES_DIR, SYNTH_TRACES_DIR, TRACES_DIR, resolve)


def _parse_selection(pairs):
    """``--select release=UWF-ZeekData24 week='2024-03-03 - 2024-03-10'`` -> dict.

    Repeating a key collects its values into a list, so several specific weeks
    can be selected at once::

        --select release=UWF-ZeekData24 'week=2024-10-27 - 2024-11-03' \
                                        'week=2024-11-03 - 2024-11-10'

    Omitting the key entirely still means "every week", which is a different
    thing: on this dataset that would pull the attack weeks in too.
    """
    selection = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise SystemExit(f"--select expects key=value, got {pair!r}")
        key, value = pair.split("=", 1)
        key, value = key.strip(), value.strip()
        if key in selection:
            prev = selection[key]
            selection[key] = (prev if isinstance(prev, list) else [prev]) + [value]
        else:
            selection[key] = value
    return selection


def build_parser():
    parser = argparse.ArgumentParser(
        prog="stanlab",
        description="Train a STAN synthesizer on network flow data and generate synthetic traffic.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    # ── datasets ──────────────────────────────────────────────────────────────
    p = sub.add_parser("datasets", help="List registered datasets and what is on disk")
    p.add_argument("--dataset", help="Only show this dataset")
    p.add_argument("--data-root", help="Override the dataset's data root")

    # ── preprocess ────────────────────────────────────────────────────────────
    p = sub.add_parser("preprocess", help="Raw dataset files -> STAN training CSV")
    p.add_argument("--dataset", help="Dataset name (default: config defaults.dataset)")
    p.add_argument("--select", nargs="*", metavar="KEY=VALUE",
                   help="Dataset selectors, e.g. release=UWF-ZeekData24 format=parquet")
    p.add_argument("--out", help="Output directory (default: build/prepared/<tag>)")
    p.add_argument("--tag", default="default", help="Name for this prepared dataset")
    p.add_argument("--anchor-ip", help="Model this host only (default: most frequent source IP, unfiltered)")
    p.add_argument("--anchor-mode", choices=["source", "either"], default="source",
                   help="'source': flows the anchor originated. 'either': all flows it takes part in.")
    p.add_argument("--overlay", nargs="*", metavar="KEY=VALUE",
                   help="A second selection to shift onto the first's timeline, "
                        "e.g. --overlay 'week=2024-03-03 - 2024-03-10'")
    p.add_argument("--snap", choices=["day", "none"], default="day",
                   help="Snap the overlay shift to whole days (preserves hour-of-day). Default: day")
    p.add_argument("--max-rows", type=int, help="Cap the number of flows used")
    p.add_argument("--window", type=int, help="Context window size (default: config)")
    p.add_argument("--data-root", help="Override the dataset's data root")
    p.add_argument("--keep-duplicates", action="store_true",
                   help="Keep rows labelled 'Duplicate' (dropped by default)")
    p.add_argument("--memory", action="store_true", default=None,
                   help="Append the two derived attack-memory columns (time since the last "
                        "attack flow, attack flows in the last hour). Default: config")

    # ── train ─────────────────────────────────────────────────────────────────
    p = sub.add_parser("train", help="Train the per-column models")
    p.add_argument("--prepared", help="Prepared directory (default: build/prepared/<tag>)")
    p.add_argument("--out", help="Run directory (default: build/runs/<tag>)")
    p.add_argument("--tag", default="default", help="Run name")
    p.add_argument("--epochs", type=int, help="Training epochs (default: config)")
    p.add_argument("--batch-size", type=int)
    p.add_argument("--window", type=int)
    p.add_argument("--lr-continuous", type=float, help="Learning rate for GMM heads")
    p.add_argument("--lr-discrete", type=float, help="Learning rate for softmax heads")
    p.add_argument("--grad-clip", type=float, help="Max gradient norm; 0 disables")
    p.add_argument("--arch-mode", choices=["A", "B"])
    p.add_argument("--save-every", type=int, default=10, help="Keep a numbered checkpoint every N epochs")
    p.add_argument("--seed", type=int)

    # ── generate ──────────────────────────────────────────────────────────────
    p = sub.add_parser("generate", help="Sample synthetic flows from a trained run")
    p.add_argument("--run", help="Run directory (default: build/runs/<tag>)")
    p.add_argument("--out", help="Output .parquet or .csv (default: build/generated/<tag>.parquet)")
    p.add_argument("--tag", default="default", help="Run name")
    p.add_argument("--rows", type=int, help="Number of flows to generate")
    p.add_argument("--duration", type=float, metavar="SECONDS",
                   help="Generate until this much traffic time has elapsed (instead of --rows)")
    p.add_argument("--checkpoint", default="latest", help="Checkpoint name, e.g. ep19")
    p.add_argument("--start-ts", type=float, help="Epoch seconds for the first flow")
    p.add_argument("--window", type=int)
    p.add_argument("--arch-mode", choices=["A", "B"])
    p.add_argument("--raw", action="store_true",
                   help="Write the canonical schema instead of the dataset's native one")
    p.add_argument("--seed", type=int)

    # ── traces ────────────────────────────────────────────────────────────────
    p = sub.add_parser("traces",
                       help="Build one interleaved benign/attack trace per anchor host")
    p.add_argument("--out", help="Output directory (default: build/traces)")
    p.add_argument("--dataset", help="Dataset name")
    p.add_argument("--select", nargs="*", metavar="KEY=VALUE",
                   help="Dataset selectors, e.g. release=UWF-ZeekData24")
    p.add_argument("--data-root", help="Override the dataset's data root")
    p.add_argument("--anchor", dest="anchors", action="append",
                   help="Restrict to this anchor IP (repeatable; default: every host that qualifies)")
    p.add_argument("--anchor-mode", choices=["source", "either"], default="source")
    p.add_argument("--snap", choices=["day", "none"], default="day")
    p.add_argument("--min-flows", type=int, default=500,
                   help="Skip hosts whose trace would be smaller than this (default: 500)")
    p.add_argument("--min-benign-pct", type=float, default=10.0,
                   help="Skip hosts below this benign share (default: 10)")
    p.add_argument("--min-bursts", type=int, default=20,
                   help="Skip attack weeks with fewer separate attack episodes (default: 20)")
    p.add_argument("--burst-gap", type=float, default=600.0,
                   help="Seconds of silence that end an attack episode (default: 600)")
    p.add_argument("--keep-duplicates", action="store_true")

    # ── synth-traces ──────────────────────────────────────────────────────────
    p = sub.add_parser("synth-traces",
                       help="Train one model per anchor and generate a synthetic twin of each trace")
    p.add_argument("--traces", help="Real traces directory (default: build/traces)")
    p.add_argument("--out", help="Output directory (default: build/traces_synth)")
    p.add_argument("--dataset", help="Dataset name")
    p.add_argument("--data-root", help="Override the dataset's data root")
    p.add_argument("--anchor", dest="anchors", action="append",
                   help="Restrict to this anchor IP (repeatable)")
    p.add_argument("--epochs", type=int, help="Epochs, or the cap on them with --row-budget")
    p.add_argument("--row-budget", type=int,
                   help="Per-trace epochs = budget / flows (capped at --epochs), so every "
                        "trace sees about the same number of training rows")
    p.add_argument("--memory", action="store_true", default=None,
                   help="Append the two derived attack-memory columns (time since the last "
                        "attack flow, attack flows in the last hour). Default: config")
    p.add_argument("--prefix", default="trace",
                   help="Run-name prefix: runs go to build/{prepared,runs}/<prefix>-<anchor> "
                        "(default: trace). Use a new one to keep a baseline run intact.")
    p.add_argument("--window", type=int)
    p.add_argument("--seed", type=int)

    # ── netshare baseline ─────────────────────────────────────────────────────
    p = sub.add_parser("netshare-export",
                       help="Write NetShare inputs + config per trace (build/netshare/<anchor>)")
    p.add_argument("--traces", help="Real traces directory (default: build/traces)")
    p.add_argument("--out", help="Output directory (default: build/netshare)")
    p.add_argument("--anchor", dest="anchors", action="append", help="Restrict to this anchor IP")
    p.add_argument("--window", type=int, default=20,
                   help="Flows per NetShare series; a multiple of 10 (default: 20)")
    p.add_argument("--steps", type=int, default=10_000,
                   help="Gradient steps per trace; epochs = steps / batches (default: 10000)")

    p = sub.add_parser("netshare-import",
                       help="Read NetShare output back as canonical twins (build/traces_netshare)")
    p.add_argument("--traces", help="Real traces directory (default: build/traces)")
    p.add_argument("--netshare", help="NetShare directory (default: build/netshare)")
    p.add_argument("--out", help="Output directory (default: build/traces_netshare)")
    p.add_argument("--anchor", dest="anchors", action="append", help="Restrict to this anchor IP")

    # ── visualize ─────────────────────────────────────────────────────────────
    p = sub.add_parser("visualize", help="Chart generated flows against the real ones")
    p.add_argument("--run", help="Run directory (default: build/runs/<tag>)")
    p.add_argument("--generated", help="Generated file (default: build/generated/<tag>.parquet)")
    p.add_argument("--out", help="Output directory (default: build/figures/<tag>)")
    p.add_argument("--tag", default="default", help="Run name")
    p.add_argument("--top", type=int, default=8, help="Categories per bar chart")

    return parser


def cmd_datasets(args, config):
    names = [args.dataset] if args.dataset else datasets.list_datasets()
    for name in names:
        adapter = datasets.get_adapter(name)
        ds_config = config.dataset_config(name)
        root = resolve(args.data_root or ds_config.get("data_root", "data"))
        print(f"\n{name}  (data_root: {root})")
        print(f"  selectors: {', '.join(adapter.selectors)}")
        found = adapter.discover(root)
        if not found:
            print("  nothing on disk — run 'bash get_data.sh'")
            continue
        for entry in found:
            bits = " ".join(f"{k}={v!r}" for k, v in entry.items() if k != "files")
            print(f"  {bits}  ({entry['files']} files)")


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="[%(levelname)s] %(message)s",
    )
    config = Config.load()
    try:
        return _dispatch(args, config)
    except (FileNotFoundError, ValueError) as exc:
        # Expected operator errors — a missing selection, a malformed file.
        # Re-raise anything else so real bugs keep their traceback.
        if args.verbose:
            raise
        raise SystemExit(f"{type(exc).__name__}: {exc}") from None


def _dispatch(args, config):
    if args.command == "datasets":
        return cmd_datasets(args, config)

    if args.command == "preprocess":
        preprocess.run(
            config,
            dataset=config.get("dataset", args.dataset),
            out_dir=args.out or PREPARED_DIR / args.tag,
            selection=_parse_selection(args.select),
            anchor_ip=args.anchor_ip,
            max_rows=args.max_rows,
            window=args.window,
            data_root=args.data_root,
            keep_duplicates=args.keep_duplicates,
            overlay=_parse_selection(args.overlay) if args.overlay else None,
            anchor_mode=args.anchor_mode,
            snap=args.snap,
            memory=args.memory,
        )
    elif args.command == "traces":
        traces.run(
            config,
            dataset=config.get("dataset", args.dataset),
            out_dir=args.out or TRACES_DIR,
            selection=_parse_selection(args.select),
            data_root=args.data_root,
            anchors=args.anchors,
            anchor_mode=args.anchor_mode,
            snap=args.snap,
            min_flows=args.min_flows,
            min_benign_pct=args.min_benign_pct,
            keep_duplicates=args.keep_duplicates,
            min_bursts=args.min_bursts,
            burst_gap=args.burst_gap,
        )
    elif args.command in ("netshare-export", "netshare-import"):
        from stanlab.baselines import netshare
        if args.command == "netshare-export":
            netshare.export(args.traces or TRACES_DIR, args.out or NETSHARE_DIR,
                            window=args.window, steps=args.steps, anchors=args.anchors)
        else:
            netshare.import_(args.traces or TRACES_DIR, args.netshare or NETSHARE_DIR,
                             args.out or NETSHARE_TRACES_DIR, anchors=args.anchors)
    elif args.command == "synth-traces":
        synthesize.run(
            config,
            dataset=config.get("dataset", args.dataset),
            traces_dir=args.traces or TRACES_DIR,
            out_dir=args.out or SYNTH_TRACES_DIR,
            epochs=args.epochs, window=args.window, seed=args.seed,
            anchors=args.anchors, data_root=args.data_root,
            row_budget=args.row_budget,
            memory=args.memory,
            prefix=args.prefix,
        )
    elif args.command == "train":
        train.run(
            config,
            prepared_dir=args.prepared or PREPARED_DIR / args.tag,
            out_dir=args.out or RUNS_DIR / args.tag,
            epochs=args.epochs, batch_size=args.batch_size, window=args.window,
            lr_continuous=args.lr_continuous, lr_discrete=args.lr_discrete,
            grad_clip=args.grad_clip, arch_mode=args.arch_mode,
            seed=args.seed, save_every=args.save_every,
        )
    elif args.command == "visualize":
        visualize.run(
            config,
            run_dir=args.run or RUNS_DIR / args.tag,
            generated=args.generated or GENERATED_DIR / f"{args.tag}.parquet",
            out_dir=args.out or FIGURES_DIR / args.tag,
            top=args.top,
        )
    elif args.command == "generate":
        generate.run(
            config,
            run_dir=args.run or RUNS_DIR / args.tag,
            out_path=args.out or GENERATED_DIR / f"{args.tag}.parquet",
            rows=args.rows, duration=args.duration, checkpoint=args.checkpoint,
            window=args.window, arch_mode=args.arch_mode, seed=args.seed,
            start_ts=args.start_ts, raw=args.raw,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
