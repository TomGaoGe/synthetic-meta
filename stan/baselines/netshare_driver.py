"""Train and generate with NetShare, one run per exported trace folder.

Runs in NetShare's own environment (see ``baselines/setup_netshare_env.sh``),
never in STAN's: NetShare pins gensim 3.8.3, annoy 1.17.1 and config_io 0.4.0.
It imports nothing from ``stanlab``.

    python baselines/netshare_driver.py build/netshare/143.88.8.12 [more folders...]
    python baselines/netshare_driver.py --all build/netshare

Each folder holds ``raw.csv`` + ``config.json`` from ``stanlab netshare-export``;
NetShare's work folder is written to ``<folder>/work``. Ray is disabled — one
machine, one model at a time. The visualization dashboard is skipped: it starts
a Flask server and blocks.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

import netshare.ray as ray
from netshare import Generator


def run(folder, stages):
    folder = Path(folder).resolve()
    config, work = folder / "config.json", folder / "work"
    if not config.exists():
        raise SystemExit(f"{folder} has no config.json; run 'stanlab netshare-export' first.")
    # Point NetShare at this folder's raw.csv wherever the folder now lives, so
    # an export made on one machine trains on another (e.g. copied to EC2).
    resolved = json.loads(config.read_text())
    resolved["global_config"]["original_data_file"] = str(folder / "raw.csv")
    config = folder / "config.resolved.json"
    config.write_text(json.dumps(resolved, indent=2))
    generator = Generator(config=str(config))
    started = time.time()
    if "train" in stages:
        print(f"[netshare] {folder.name}: train", flush=True)
        generator.train(work_folder=str(work))
    if "generate" in stages:
        print(f"[netshare] {folder.name}: generate", flush=True)
        generator.generate(work_folder=str(work))
    print(f"[netshare] {folder.name}: done in {time.time() - started:.0f}s", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folders", nargs="+", help="Exported trace folders (or the parent, with --all)")
    parser.add_argument("--all", action="store_true",
                        help="Treat the single argument as build/netshare and run every trace in export.json")
    parser.add_argument("--stage", choices=["train", "generate", "both"], default="both")
    args = parser.parse_args(argv)

    folders = args.folders
    if args.all:
        # Folders are named by anchor under the export root, which may have
        # moved since export; never trust the absolute paths recorded there.
        root = Path(folders[0])
        exported = json.loads((root / "export.json").read_text())
        folders = [str(root / t["anchor_ip"]) for t in exported["traces"]]
    stages = ("train", "generate") if args.stage == "both" else (args.stage,)

    # Our key includes a synthetic window index, so repeated generated keys are
    # expected; keep them (patched in by setup_netshare_env.sh).
    os.environ["NETSHARE_KEEP_DUPLICATE_KEYS"] = "1"
    ray.config.enabled = False
    ray.init(address="auto")
    failed = []
    try:
        for folder in folders:
            try:
                run(folder, stages)
            except Exception as exc:  # one bad trace must not lose the rest
                print(f"[netshare] {Path(folder).name}: FAILED {type(exc).__name__}: {exc}",
                      file=sys.stderr, flush=True)
                failed.append(folder)
    finally:
        ray.shutdown()
    if failed:
        raise SystemExit(f"{len(failed)} failed: {', '.join(failed)}")


if __name__ == "__main__":
    main()
