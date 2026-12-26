"""Separate holdout for local engines only. Run after freezing the checker."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from bench.run import DATA, count, engine, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "names",
        nargs="*",
        default=[
            "desktop",
            "research",
            "review",
            "harper",
            "languagetool",
            "pb",
            "roberta",
            "og",
            "kotoshu",
        ],
    )
    names = parser.parse_args().names
    data = DATA / "technical.jsonl"
    rows = list(map(json.loads, data.read_text().splitlines()))
    assert len({r["id"] for r in rows}) == len(rows) == 100
    report = {"data_sha256": hashlib.sha256(data.read_bytes()).hexdigest(), "engines": {}}
    for name in names:
        correct = engine(name)
        total = Counter()
        by_class = {}
        for row in rows:
            pred = correct(row["text"])
            scores = count(row, pred)
            total.update(scores)
            by_class.setdefault(row["category"], Counter()).update(scores)
        print(name, summary(total), flush=True)
        report["engines"][name] = dict(
            summary(total), categories={k: summary(c) for k, c in sorted(by_class.items())}
        )
        del correct
    Path("results/technical.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
