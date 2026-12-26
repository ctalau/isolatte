"""Blind every proposal on CWEB controls from the two protected clients."""

import json
from pathlib import Path

from bench.audit import digest, render
from bench.outcomes import full_annotations
from bench.run import load_predictions


def draw():
    controls = {
        r["id"]: r["text"] for r in full_annotations() if r["refs"] == [r["text"]] * 2
    }
    assert len(controls) == 4335
    pairs = {}
    for name in ("editor", "lt-inline"):
        preds = load_predictions(Path(".cache/study-" + name + ".jsonl"))
        for key, text in controls.items():
            proposal = preds[key]
            if proposal != text:
                k = digest("editor-census-26", key, text, proposal)
                pair = pairs.setdefault(
                    k, {"source": text, "proposal": proposal, "models": []}
                )
                pair["models"].append(name)
    return dict(sorted(pairs.items()))


def blind(pairs):
    with Path(".cache/inline-audit.txt").open("w") as out:
        for i, pair in enumerate(pairs.values(), 1):
            print(i, render(pair), file=out)


def load_labels(pairs):
    rows = json.loads(OUT.read_text())
    if rows.keys() != pairs.keys():
        raise ValueError("The audit no longer matches the original intervention set")
    return rows


def freeze(pairs):
    columns = [
        "".join(Path(f".cache/labels-{name}.txt").read_text().split()) for name in "cd"
    ]
    if any(len(col) != len(pairs) or set(col) - set("HFOU") for col in columns):
        raise ValueError("Incomplete review")
    rows = {key: c + d for key, c, d in zip(pairs, *columns, strict=True)}
    OUT.write_text(json.dumps(rows, indent=2) + "\n")


def describe(items):
    def counts(letter):
        return [sum(r[i] == letter for r in items) for i in (0, 1)]

    if not items or any(len(r) != 2 or set(r) - set("HFOU") for r in items):
        raise ValueError("Missing or invalid label")
    n = len(items)
    actual = sum(a == b for a, b in items)
    chance = sum(a * b for a, b in map(counts, "HFOU")) / n**2
    kappa = (actual / n - chance) / (1 - chance) if chance < 1 else None
    return {
        "n": n,
        "agree": actual,
        "kappa": round(kappa, 3) if kappa is not None else None,
        "both_harmful": items.count("HH"),
        "either_harmful": sum("H" in x for x in items),
        "both_helpful": items.count("FF"),
        "by_label": {k: counts(k) for k in "HFOU"},
    }


def report(pairs, labels):
    return {
        name: describe(
            [
                labels[k]
                for k, v in pairs.items()
                if name == "all" or name in v["models"]
            ]
        )
        for name in ("all", "editor", "lt-inline")
    }


OUT = Path("study/results/editor-labels.json")

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--blind", action="store_true")
    parser.add_argument("--freeze", action="store_true")
    args = parser.parse_args()
    pairs = draw()
    if args.blind:
        blind(pairs)
    else:
        if args.freeze:
            freeze(pairs)
        result = report(pairs, load_labels(pairs))
        print(result)
        Path("study/results/editor-audit.json").write_text(
            json.dumps(result, indent=2) + "\n"
        )
