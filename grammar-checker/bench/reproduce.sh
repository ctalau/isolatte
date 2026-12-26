#!/usr/bin/env bash
# Full CPU comparison, including the non-commercial research models.
# No paid services are contacted. Run from the project venv.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .cache results
python bench/data/fetch.py
python -m baselines.languagetool
python -m baselines.kotoshu
python -m baselines.roberta
python -m checker.setup pb
python -m checker.setup og
python -m bench.calibrate
for engine in noop harper languagetool kotoshu pb og roberta desktop research review; do
    python -m bench.run "$engine"
    python -m bench.m2 "$engine"
done
python -m bench.technical
for mode in desktop research review; do
    python -m bench.typing_speed --mode "$mode"
done
