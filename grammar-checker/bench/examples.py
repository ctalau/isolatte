"""Publish original technical cases only. Keep third-party text and API metadata private."""

import html
import json
from collections import defaultdict
from pathlib import Path

from bench.run import DATA, load_predictions
from bench.tables import SYSTEMS, get


def literal(s):
    return "<code>" + html.escape(s, quote=False).replace("|", "&#124;") + "</code>"


def case_table(row, outputs):
    """Collapse identical complete strings. Keep the source and reference visible even on misses."""
    group = defaultdict(list)
    source = row["text"]
    (target,) = row["refs"]
    group[source] = []
    group[target] = []
    for name, pred in outputs.items():
        group[pred[row["id"]]].append(SYSTEMS[name])
    lines = ["| Outcome | Text | Engines |", "|---|---|---|"]
    for text, engines in group.items():
        if text == source:
            label = "Unchanged" if source != target else "Correct as written"
        elif text == target:
            label = "Exact repair"
        else:
            label = "Other change"
        lines.append(f"| {label} | {literal(text)} | {', '.join(engines) or 'None'} |")
    return "\n".join(lines)


def main():
    rows = list(map(json.loads, (DATA / "technical.jsonl").read_text().splitlines()))
    saved = get("technical")["engines"]
    outputs = {
        k: load_predictions(Path(f".cache/technical-{k}.jsonl"))
        for k in SYSTEMS
        if k in saved and k != "noop"
    }
    by_type = defaultdict(list)
    for name, pred in outputs.items():
        if pred.keys() != {r["id"] for r in rows}:
            raise ValueError(f"{name} technical IDs differ")
        fixed = sum(r["text"] not in r["refs"] and pred[r["id"]] in r["refs"] for r in rows)
        changed = sum(r["text"] in r["refs"] and pred[r["id"]] != r["text"] for r in rows)
        if fixed != saved[name]["fixed"] or changed != saved[name]["clean_changed"]:
            raise ValueError(f"{name} technical scores differ")
    for row in rows:
        by_type[row["category"]].append(row)
    blocks = [
        "# Technical proofreading examples",
        "Actual outputs on the 100 original [technical cases](bench/data/technical.jsonl). Each engine appears once per case. The first row shows the input. Each subsequent row groups engines that produced the same complete string. An alternative change can be linguistically valid. The primary metric accepts only the reference string. See [settings](RESULTS.md) and [totals](TABLES.md#short-original-cases). No custom vocabulary was loaded.",
        " · ".join(
            f"[{k.replace('_', ' ').title()}](#{k.replace('_', '-')})" for k in sorted(by_type)
        ),
    ]
    for key in sorted(by_type):
        blocks.append("## " + key.replace("_", " ").title())
        for row in by_type[key]:
            blocks.extend(["### " + row["id"], case_table(row, outputs)])
    Path("EXAMPLES.md").write_text("\n\n".join(blocks) + "\n")


if __name__ == "__main__":
    main()
