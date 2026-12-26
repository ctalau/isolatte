"""Reuse the frozen 2,000 predictions and run a local engine on the other CWEB rows."""

import argparse
import json
import re
from pathlib import Path

from bench.run import cases, engine, load_predictions
from bench.standard import full_cweb, require_all


def extend(name):
    subset = cases("cweb")
    cached = load_predictions(Path(f".cache/{name}.jsonl"))
    require_all(cached, subset, "cweb-")
    inputs = list(full_cweb())
    sources = {r["id"]: r["text"] for r in inputs}
    if len(subset) != 2000 or any(sources[r["id"]] != r["text"] for r in subset):
        raise ValueError("Unexpected CWEB subset")
    correct = engine(name)
    dest = Path(f".cache/{name}-full.jsonl")
    tmp = dest.with_suffix(".partial")
    with tmp.open("w", encoding="utf-8") as out:
        for i, row in enumerate(inputs, 1):
            key = row["id"]
            corrected = cached[key] if key in cached else correct(row["text"])
            print(json.dumps({"id": key, "corrected": corrected}), file=out)
            if i % 1000 == 0:
                print(name, i, "/", len(inputs), flush=True)
    tmp.replace(dest)
    print(name, len(inputs), "rows including", len(subset), "reused", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engines", nargs="+")
    args = parser.parse_args()
    for name in args.engines:
        if not re.fullmatch(r"[a-z0-9_-]+", name):
            parser.error("Use a short lowercase engine name")
        extend(name)


if __name__ == "__main__":
    main()
