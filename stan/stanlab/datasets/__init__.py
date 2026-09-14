"""Dataset registry.

To add a dataset: write an adapter in this package and add it to ``REGISTRY``.
Nothing outside this package needs to change — ``--dataset <name>`` picks it up.
"""

from stanlab.datasets.base import DatasetAdapter
from stanlab.datasets.uwf_zeek import UwfZeekAdapter

REGISTRY = {
    UwfZeekAdapter.name: UwfZeekAdapter,
}


def list_datasets():
    return sorted(REGISTRY)


def get_adapter(name):
    try:
        return REGISTRY[name]()
    except KeyError:
        raise SystemExit(
            f"Unknown dataset {name!r}. Available: {', '.join(list_datasets())}"
        ) from None


__all__ = ["DatasetAdapter", "REGISTRY", "get_adapter", "list_datasets"]
