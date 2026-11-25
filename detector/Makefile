# Detector: sequence models trained on real, synthetic and lab traffic. Run every target from detector/.
PY := .venv/bin/python

.PHONY: help setup get-data check build build-lab baseline synthetic importance fidelity matrix final all clean

help:
	@echo "setup       create .venv and install requirements"
	@echo "get-data    download the UWF-ZeekData24 weeks into data/uwf_baseline/"
	@echo "check       verify the UWF conversion against the STAN input traces"
	@echo "build       build data/processed/ tables from UWF and the synthetic traces"
	@echo "build-lab   build data/processed/lab.parquet from ../x86/build/final (needs the lab runs)"
	@echo "baseline    4 models x 5 settings x 3 seeds on real UWF            (~40 min)"
	@echo "synthetic   4 models trained on each synthetic source, tested on UWF (~45 min)"
	@echo "importance  feature importance for the Transformer                 (~5 min)"
	@echo "fidelity    how closely STAN / NetShare match their real source    (~5 min)"
	@echo "matrix      every source tested on UWF and on the lab              (~20 min)"
	@echo "final       train + save models/final_transformer.pt               (~15 min)"
	@echo "all         everything above, in order"

setup:
	python3 -m venv .venv
	$(PY) -m pip install -q -r requirements.txt

get-data:
	bash scripts/get_uwf.sh

check:
	$(PY) -m pipeline.check_stan_repro

build:
	$(PY) -m pipeline.build_baseline
	$(PY) -m pipeline.build_synthetic

build-lab:
	$(PY) -m pipeline.build_lab

baseline:
	$(PY) -m modeling.train_baseline

synthetic:
	$(PY) -m modeling.train_synthetic

importance:
	$(PY) -m modeling.feature_importance

fidelity:
	$(PY) -m experiments.fidelity

matrix:
	$(PY) -m experiments.matrix

final:
	$(PY) -m modeling.train_final

all: get-data check build build-lab baseline synthetic importance fidelity matrix final

clean:
	rm -f data/processed/*.parquet
