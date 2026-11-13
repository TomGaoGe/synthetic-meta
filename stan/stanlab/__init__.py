"""STAN synthetic network-flow pipeline: preprocess -> train -> generate.

Kept deliberately free of imports so ``python -m stanlab`` stays fast and the
submodules can import each other without cycles.
"""

__version__ = "0.1.0"
