"""Load ``config/stan.yaml`` and merge CLI overrides on top of it."""

import logging

import yaml

from stanlab.paths import CONFIG_FILE

logger = logging.getLogger(__name__)


class Config:
    """Read-only view over the merged configuration."""

    def __init__(self, raw):
        self.raw = raw
        self.defaults = raw.get("defaults", {})
        self.model = raw.get("model", {})
        self.datasets = raw.get("datasets", {})

        # YAML maps integer keys to ints already, but a hand-edited file may
        # quote them. Normalize so column lookups are always int-keyed.
        cats = self.model.get("categorical_columns", {})
        self.model["categorical_columns"] = {int(k): int(v) for k, v in cats.items()}

    @classmethod
    def load(cls, path=CONFIG_FILE):
        with open(path) as f:
            return cls(yaml.safe_load(f) or {})

    def get(self, key, override=None):
        """CLI override wins; otherwise fall back to ``defaults``."""
        return override if override is not None else self.defaults.get(key)

    def dataset_config(self, name):
        return self.datasets.get(name, {})

    def model_kwargs(self):
        """Keyword arguments for ``STANSynthesizer``, minus the runtime ones."""
        return {
            "dim_in": self.model["dim_in"],
            "discrete_columns": self.model["discrete_columns"],
            "categorical_columns": dict(self.model["categorical_columns"]),
            "execute_order": self.model["execute_order"],
        }
