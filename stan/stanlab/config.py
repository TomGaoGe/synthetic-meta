"""Load ``config/stan.yaml`` and merge CLI overrides on top of it."""

import logging

import yaml

from stanlab.encoding import BASE_DIM, COL_HOUR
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

    def model_kwargs(self, encoder=None):
        """Keyword arguments for ``STANSynthesizer``, minus the runtime ones.

        ``config/stan.yaml`` describes only the fixed core layout, because the
        label block's width is fitted per dataset. Pass the encoder and it is
        appended here; pass nothing and you get the core alone.
        """
        kwargs = {
            "dim_in": self.model["dim_in"],
            "discrete_columns": [list(g) for g in self.model["discrete_columns"]],
            "categorical_columns": dict(self.model["categorical_columns"]),
            "execute_order": list(self.model["execute_order"]),
        }
        if encoder is None:
            return kwargs
        if kwargs["dim_in"] != BASE_DIM:
            raise SystemExit(
                f"config/stan.yaml sets model.dim_in={kwargs['dim_in']}, but that key "
                f"describes the fixed core layout only and must equal {BASE_DIM}. The "
                f"label block is appended from the fitted encoder."
            )

        block = encoder.label_columns
        kwargs["dim_in"] = encoder.dim
        kwargs["discrete_columns"].append(block)
        kwargs["execute_order"].insert(self._label_position(kwargs["execute_order"]), block[0])
        # Attack memory is derived, not predicted: no head, visible to all.
        if encoder.memory_columns:
            kwargs["derived_columns"] = encoder.memory_columns
        return kwargs

    @staticmethod
    def _label_position(order):
        """Where the label goes in ``execute_order``.

        Early, because the mask is progressive: a column can only condition on
        columns generated before it, and port, protocol and volume should all
        be conditioned on whether this is attack traffic — that conditioning is
        the entire point of modelling the label.

        But *after* hour-of-day, not before it. ``time_series_sample`` does not
        sample the hour; it writes it from elapsed time when its turn comes up
        in this order. A label placed ahead of it would be generated against a
        context where the hour is still zero, on every single flow.
        """
        return order.index(COL_HOUR) + 1 if COL_HOUR in order else 0
