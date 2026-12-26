"""Score frozen technical cases with local engines or cached third-party outputs."""

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from bench.run import DATA, count, engine, load_predictions, summary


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
    parser.add_argument("--cached", action="store_true", help="Read .cache/technical-ENGINE.jsonl")
    args = parser.parse_args()
    data = DATA / "technical.jsonl"
    rows = list(map(json.loads, data.read_text().splitlines()))
    ids = {r["id"] for r in rows}
    if len(ids) != len(rows) or len(rows) != 100:
        raise ValueError("Invalid technical set")
    digest = hashlib.sha256(data.read_bytes()).hexdigest()
    dest = Path("results/technical.json")
    dest.parent.mkdir(exist_ok=True)
    Path(".cache").mkdir(exist_ok=True)
    report = (
        json.loads(dest.read_text()) if dest.exists() else {"data_sha256": digest, "engines": {}}
    )
    if report["data_sha256"] != digest:
        raise ValueError("Refusing to mix different technical sets")
    for name in args.names:
        if not re.fullmatch(r"[a-z0-9_-]+", name):
            parser.error("Use a short lowercase engine name")
        path = Path(f".cache/technical-{name}.jsonl")
        if not args.cached:
            correct = engine(name)
            with path.open("w") as stream:
                for row in rows:
                    print(
                        json.dumps({"id": row["id"], "corrected": correct(row["text"])}),
                        file=stream,
                    )
            del correct
        outputs = load_predictions(path)
        if outputs.keys() != ids:
            raise ValueError(f"{name} technical IDs do not match")
        total = Counter()
        by_class = {}
        for row in rows:
            scores = count(row, outputs[row["id"]])
            total.update(scores)
            by_class.setdefault(row["category"], Counter()).update(scores)
        print(name, summary(total), flush=True)
        report["engines"][name] = dict(
            summary(total), categories={k: summary(c) for k, c in sorted(by_class.items())}
        )
        dest.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
