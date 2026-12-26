"""Resample CTSEG grammar items, preserving pairs and model alignment."""

import argparse
import json
from hashlib import sha256
from itertools import groupby
from pathlib import Path

import numpy as np

from bench.run import load_predictions
from study.ctseg import VERSION, counts, pairs

REFERENCE = "lt-dec"
CONTROLS = (REFERENCE, "desktop", "review")
MODELS = (
    *CONTROLS[1:],
    "live",
    "compact",
    "quiet",
    "assist",
    "base",
    "fast",
    "selective",
    "ensemble",
    "guard",
    "web",
)
METRICS = ("exact_and_control_preserved", "control_changed")
SEED = 20261226
REPLICATES = 20_000
OUT = Path("study/results/uncertainty.json")


def load(name, expected):
    control = name in CONTROLS
    path = Path(".cache") / f"{'ctseg' if control else 'study'}-{name}.jsonl"
    pred = load_predictions(path)
    selected = {k: v for k, v in pred.items() if k.startswith("ctseg-")}
    if len(pred) != (3156 if control else 12160) or selected.keys() != expected:
        raise ValueError(f"{path} lacks the complete expected run")
    return selected, sha256(path.read_bytes()).hexdigest()


def summarize(deltas, size, seed=SEED, replicates=REPLICATES):
    """deltas[cluster, comparison, metric] stores signed differences in counts."""
    rng = np.random.Generator(np.random.PCG64(seed))
    n = len(deltas)
    samples = np.empty((replicates, *deltas.shape[1:]), dtype=np.int32)
    for start in range(0, replicates, 256):
        block = samples[start : start + 256]
        idx = rng.integers(n, size=(len(block), n))
        block[:] = deltas[idx].sum(axis=1, dtype=np.int32)
    scale = 100 / (n * size)
    bounds = np.quantile(samples, (0.025, 0.975), axis=0, method="linear")
    return np.round(deltas.sum(axis=0) * scale, 4), np.round(bounds * scale, 4)


def compare(models):
    rows = sorted(pairs(), key=lambda p: p.item)
    clusters = [list(group) for _, group in groupby(rows, key=lambda p: p.item)]
    if len(clusters) != 263 or any(len(group) != 6 for group in clusters):
        raise ValueError("Expected 263 grammar items with six pairs per item")
    expected = {p.uid(side) for p in rows for side in ("source", "control")}
    scores, hashes = {}, {}
    for name in (REFERENCE, *models):
        pred, hashes[name] = load(name, expected)
        totals = [counts(group, pred) for group in clusters]
        scores[name] = np.array(
            [[c[k] for k in METRICS] for c in totals], dtype=np.int8
        )
    contrasts = [(name, REFERENCE) for name in models]
    for a, b in (("quiet", "live"), ("ensemble", "fast")):
        if a in scores and b in scores:
            contrasts.append((a, b))
    diffs = np.stack([scores[a] - scores[b] for a, b in contrasts], axis=1)
    delta, ci = summarize(diffs, len(clusters[0]))
    comparisons = []
    for i, (a, b) in enumerate(contrasts):
        item = {"engine": a, "reference": b}
        for j, key in enumerate(METRICS):
            item[key] = {
                "delta_pp": float(delta[i, j]),
                "ci95_pp": ci[:, i, j].tolist(),
            }
        comparisons.append(item)
    return {
        "ctseg_revision": VERSION,
        "predictions_sha256": hashes,
        "method": "paired percentile bootstrap by grammar item, unadjusted",
        "clusters": len(clusters),
        "pairs": len(rows),
        "seed": SEED,
        "rng": "PCG64",
        "numpy": np.__version__,
        "replicates": REPLICATES,
        "comparisons": comparisons,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "models",
        nargs="*",
        help="Optional subset for a preview. Omit to save the complete analysis.",
    )
    args = parser.parse_args()
    if not set(args.models) <= set(MODELS) or len(set(args.models)) != len(args.models):
        parser.error(
            f"Choose distinct engines from {MODELS}. {REFERENCE} is included automatically."
        )
    report = compare(args.models or MODELS)
    if not args.models:
        OUT.parent.mkdir(exist_ok=True)
        OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(
        "| Comparison | Joint success Δ pp [95% CI] | Changed control Δ pp [95% CI] |"
    )
    print("|---|---:|---:|")
    for item in report["comparisons"]:
        fields = [f"{item['engine']} minus {item['reference']}"]
        for metric in METRICS:
            lo, hi = item[metric]["ci95_pp"]
            fields.append(f"{item[metric]['delta_pp']:+.2f} [{lo:+.2f}, {hi:+.2f}]")
        print("| " + " | ".join(fields) + " |")


if __name__ == "__main__":
    main()
