"""Filesystem layout for the STAN pipeline.

Everything is anchored to ``stan/`` (the directory containing this package),
so commands behave the same regardless of the working directory they run from.
"""

from pathlib import Path

STAN_ROOT = Path(__file__).resolve().parent.parent
CONFIG_FILE = STAN_ROOT / "config" / "stan.yaml"
DATA_DIR = STAN_ROOT / "data"
BUILD_DIR = STAN_ROOT / "build"
PREPARED_DIR = BUILD_DIR / "prepared"
RUNS_DIR = BUILD_DIR / "runs"
GENERATED_DIR = BUILD_DIR / "generated"
FIGURES_DIR = BUILD_DIR / "figures"
TRACES_DIR = BUILD_DIR / "traces"
SYNTH_TRACES_DIR = BUILD_DIR / "traces_synth"
NETSHARE_DIR = BUILD_DIR / "netshare"            # NetShare inputs + work folders
NETSHARE_TRACES_DIR = BUILD_DIR / "traces_netshare"

# Filenames written into a prepared/ or run/ directory.
TRAIN_CSV = "train.csv"
ENCODING_JSON = "encoding.json"
SELECTION_JSON = "selection.json"
TRAIN_LOSS_CSV = "train_loss.csv"
CHECKPOINTS_DIR = "checkpoints"


def resolve(path, base=STAN_ROOT):
    """Resolve ``path`` against ``base`` unless it is already absolute."""
    path = Path(path)
    return path if path.is_absolute() else (base / path)
