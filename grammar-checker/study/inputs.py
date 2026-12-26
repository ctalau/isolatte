"""Export only source text, identifiers and paragraph groupings."""

import json
from pathlib import Path

from bench.paragraphs import paragraphs
from bench.run import cases
from bench.standard import full_cweb


def read(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def examples():
    yield from cases("conll14")
    yield from cases("jfleg")
    yield from full_cweb()
    yield from read("bench/data/technical.jsonl")
    yield from read(".cache/ctseg-input.jsonl")


def export():
    rows = list(examples())
    assert len({r["id"] for r in rows}) == len(rows) == 12160
    blind = [{"id": x["id"], "text": x["text"]} for x in rows]
    Path(".cache/study.jsonl").write_text("".join(json.dumps(x) + "\n" for x in blind))
    groups = [p["sentence_ids"] for p in paragraphs()]
    Path(".cache/study-gpu.json").write_text(
        json.dumps({"rows": blind, "paragraphs": groups})
    )


if __name__ == "__main__":
    export()
