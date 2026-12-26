"""Reproduce the 500-item accuracy table and compare frozen single suggestions."""

import argparse
import csv
import json
import re
from collections import Counter
from hashlib import sha256
from pathlib import Path

import numpy as np

from bench.run import load_predictions
from checker.edits import apply, select
from checker.inline import Inline, difference
from study.paired_web import exact_p, holm
from study.sahu_data import CACHE, PRODUCTS, SHA256, download, examples, normalize

RESULTS = Path("study/results")
CATEGORIES = (
    "Sentence Structure Error",
    "Punctuation Error",
    "Spelling Error",
    "Syntax Error",
    "Semantic Error",
)
MODELS = ("editor", "ensemble", "web", "lt-dec")


def read(path):
    return [json.loads(row) for row in path.read_text().splitlines()]


def paths(name):
    return CACHE / f"sahu-{name}.jsonl"


def checksum(path):
    return sha256(path.read_bytes()).hexdigest()


def first_and_all(text, edits):
    selected = select(text, edits)
    return apply(text, selected[:1]), apply(text, selected)


def predict(names):
    rows = read(paths("blind"))
    ids = {row["id"] for row in rows}
    if (
        len(ids) != 500
        or len(ids) != len(rows)
        or any(set(row) != {"id", "text"} for row in rows)
    ):
        raise ValueError("Invalid source-only export")
    for name in names:
        if name == "lt-dec":
            from baselines.languagetool import LanguageTool

            lt = LanguageTool(snapshot=True)
        else:
            raw = load_predictions(paths("ensemble" if name == "ensemble" else "web"))
            if raw.keys() != ids:
                raise ValueError("Mismatched model inputs")
            if name == "editor":
                client = Inline()
        with paths(name + "-choices").open("w") as out:
            for row in rows:
                text, key = row["text"], row["id"]
                if name == "lt-dec":
                    edits = lt.check(text)
                elif name == "editor":
                    edits = client.suggestions(text, raw[key])
                else:
                    edits = list(difference(text, raw[key]))
                first, full = first_and_all(text, edits)
                print(json.dumps({"id": key, "first": first, "all": full}), file=out)


def hit(row, text):
    output = normalize(text)
    return output != row["text"] and output in row["refs"]


def typography(text):
    """Diagnostic only. Preserve punctuation while ignoring spaces before it."""
    return re.sub(
        r"\s+([.,:;?!])",
        r"\1",
        normalize(text).translate(str.maketrans("‘’“”", "''\"\"")),
    )


def matched(rows, first, second):
    groups = Counter()
    for r, a, b in zip(rows, first, second, strict=True):
        groups[r["text"]] += int(a) - int(b)
    # Pairs of identical inputs are kept together throughout resampling.
    delta = np.array(list(groups.values()))
    weights = np.array(list(Counter(r["text"] for r in rows).values()))
    rng = np.random.default_rng(20261226)
    samples = []
    for _ in range(40):
        ix = rng.integers(len(delta), size=(500, len(delta)))
        samples.extend(100 * delta[ix].sum(1) / weights[ix].sum(1))
    return {
        "first_only": sum(a and not b for a, b in zip(first, second, strict=True)),
        "second_only": sum(b and not a for a, b in zip(first, second, strict=True)),
        "both": sum(a and b for a, b in zip(first, second, strict=True)),
        "delta_pp": round(100 * (sum(first) - sum(second)) / len(first), 3),
        "ci95_pp": np.quantile(samples, [0.025, 0.975]).round(3).tolist(),
        "p": exact_p(delta),
    }


def evaluate():
    rows = examples(download())
    blind = [{"id": r["id"], "text": r["text"]} for r in rows]
    trace = json.loads((CACHE / "sahu-trace.json").read_text())
    run_input = (
        paths("blind") if trace["n"] == len(rows) else CACHE / "paper-input.jsonl"
    )
    if (
        read(paths("blind")) != blind
        or read(run_input)[: len(rows)] != blind
        or trace["input_sha256"] != checksum(run_input)
        or trace["n"] != len(read(run_input))
    ):
        raise ValueError("Mismatched workbook or GPU input")
    hits = {p: [r["products"][p] for r in rows] for p in PRODUCTS}
    systems = {p: {"source": "workbook"} for p in PRODUCTS}
    outcomes = [[r["id"]] for r in rows]
    for name in MODELS:
        path = paths(name + "-choices")
        choices = read(path)
        if [x["id"] for x in choices] != [x["id"] for x in rows]:
            raise ValueError("Missing or reordered predictions")
        hits[name] = [hit(r, c["first"]) for r, c in zip(rows, choices, strict=True)]
        for out, row, proposal, ok in zip(
            outcomes, rows, choices, hits[name], strict=True
        ):
            changed = normalize(proposal["first"]) != row["text"]
            out.append("match" if ok else "other" if changed else "unchanged")
        systems[name] = {
            "source": "run",
            "choices_sha256": checksum(path),
            "changed": sum(
                normalize(c["first"]) != r["text"]
                for r, c in zip(rows, choices, strict=True)
            ),
            "typography_correct": sum(
                typography(c["first"]) != typography(r["text"])
                and any(typography(c["first"]) == typography(ref) for ref in r["refs"])
                for r, c in zip(rows, choices, strict=True)
            ),
            "multi": sum(c["first"] != c["all"] for c in choices),
            "all_correct": sum(
                hit(r, c["all"]) for r, c in zip(rows, choices, strict=True)
            ),
        }
    for name, flags in hits.items():
        systems[name].update(
            correct=sum(flags),
            accuracy_pct=sum(flags) / 5,
            by_category={
                k: sum(
                    v for r, v in zip(rows, flags, strict=True) if r["category"] == k
                )
                for k in CATEGORIES
            },
            without_spelling=sum(
                v
                for r, v in zip(rows, flags, strict=True)
                if r["category"] != "Spelling Error"
            ),
            sensitivity_n498=sum(
                v
                for r, v in zip(rows, flags, strict=True)
                if r["id"] not in {"sahu-079", "sahu-469"}
            ),
        )
    comparisons = []
    for a in ("editor", "ensemble"):
        for b in PRODUCTS:
            comparisons.append(
                {"first": a, "second": b, **matched(rows, hits[a], hits[b])}
            )
    for c, p in zip(comparisons, holm([c["p"] for c in comparisons]), strict=True):
        c["holm_p"] = p
    report = {
        "n": len(rows),
        "unique": len({r["text"] for r in rows}),
        "references": sum(len(r["refs"]) for r in rows),
        "workbook_sha256": SHA256,
        "input_sha256": checksum(paths("blind")),
        "run_sha256": trace["input_sha256"],
        "systems": systems,
        "comparisons": comparisons,
    }
    with (RESULTS / "sahu-outcomes.csv").open("w", newline="") as out:
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["id", *MODELS])
        writer.writerows(outcomes)
    (RESULTS / "sahu.json").write_text(json.dumps(report, indent=2) + "\n")
    (RESULTS / "sahu-trace.json").write_text(json.dumps(trace, indent=2) + "\n")
    print(json.dumps(systems, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("task", choices=["score", "local", "compose"])
    args = cli.parse_args()
    if args.task == "score":
        evaluate()
    else:
        predict(("lt-dec",) if args.task == "local" else MODELS[:-1])
