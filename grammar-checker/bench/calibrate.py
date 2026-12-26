"""Measure one-pass RoBERTa gates on development sentences only."""

import json
from collections import Counter
from pathlib import Path

from baselines.roberta import Roberta
from bench.data.fetch import CWEB, JFLEG, fetch, untokenize
from bench.run import count, summary
from checker.edits import apply, select


def development():
    for key, prefix, suffixes in [
        ("cweb", CWEB + "/CWEB-G.dev.", ["source", "ann1", "ann2"]),
        ("jfleg", JFLEG[:-4] + "dev/dev.", ["src", "ref0", "ref1", "ref2", "ref3"]),
    ]:
        columns = [fetch(prefix + suffix).decode().splitlines() for suffix in suffixes]
        for j, strings in enumerate(zip(*columns, strict=True)):
            if j >= 1000:
                break
            text, *refs = map(untokenize, strings) if key == "jfleg" else strings
            yield key, {"text": text, "refs": refs}


def main():
    model = Roberta()
    gates = [0, 0.4, 0.55, 0.65, 0.75, 0.85, 0.90, 0.95]
    totals = {key: {gate: Counter() for gate in gates} for key in ["cweb", "jfleg"]}
    for key, row in development():
        edits = model.check(row["text"])
        for gate in gates:
            best = select(row["text"], [e for e in edits if e["confidence"] >= gate])
            pred = apply(row["text"], best)
            totals[key][gate].update(count(row, pred))
    report = {
        key: {gate: summary(counts) for gate, counts in scores.items()}
        for key, scores in totals.items()
    }
    for key, scores in report.items():
        for gate, s in scores.items():
            print(key, gate, s["f05"], s["false_alarm"], s["fixed_rate"])
    Path("results/calibration.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
