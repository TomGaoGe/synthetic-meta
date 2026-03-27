#!/usr/bin/env python3
"""Generate a standalone netplan YAML for a given VM.

This is a convenience wrapper around render_cloud_init.py's network-config
output, useful for debugging or manual application inside a guest.
"""

import argparse
from pathlib import Path

import yaml
from jinja2 import Environment, FileSystemLoader

# Reuse the config loader from render_cloud_init
from render_cloud_init import load_config, load_vm_overrides, build_template_vars


def main():
    parser = argparse.ArgumentParser(description="Generate netplan config for a VM")
    parser.add_argument("vm_name", help="VM name (client, router, server)")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root)
    lab = load_config(repo_root)
    overrides = load_vm_overrides(repo_root, args.vm_name)
    tvars = build_template_vars(lab, args.vm_name, overrides)

    env = Environment(
        loader=FileSystemLoader(str(repo_root / "cloud-init" / "templates")),
        keep_trailing_newline=True,
    )
    tmpl = env.get_template("network-config.j2")
    print(tmpl.render(**tvars))


if __name__ == "__main__":
    main()
