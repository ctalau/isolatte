"""Also credit intended repairs that come with unrelated changes."""

import json
from pathlib import Path

from bench.run import changes, load_predictions
from study.editor_report import NAMES
from study.inputs import read


def evaluate(rows, output):
    fixed = extra = touch = 0
    by_type = {}
    for row in rows:
        source = row["corrupted"]
        gold = changes(source, row["text"])
        if len(gold) != 1:
            raise ValueError(f"Expected a single token edit at {row['id']}")
        ((a, b, _),) = gold
        proposed = changes(source, output[row["error_id"]])
        touch += any(i < b and a < j for i, j, _ in proposed)
        extra += len(proposed - gold)
        fixed += int(gold <= proposed)
        group = row["category"]
        by_type[group] = by_type.get(group, 0) + int(gold <= proposed)
    return {
        "pairs": len(rows),
        "overlapping_token_change": touch,
        "target_repaired": fixed,
        "other_token_changes": extra,
        "repairs_by_type": by_type,
    }


if __name__ == "__main__":
    pairs = read(".cache/editor-pairs.jsonl")
    report = {
        k: evaluate(pairs, load_predictions(Path(f".cache/editor-{k}.jsonl")))
        for k in NAMES
    }
    out = Path("study/results/target-edits.json")
    out.write_text(json.dumps(report, indent=2) + "\n")
    for k, v in report.items():
        print(k, v)
