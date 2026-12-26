"""Apply the editor's exact postprocessing to sentence-level Web outputs."""

import json
import sys
from pathlib import Path

from bench.run import load_predictions
from checker.edits import apply
from checker.inline import Inline
from study.inputs import read


def compose(rows, predictions, dest):
    checker = Inline()
    if {r["id"] for r in rows} != predictions.keys() or len(rows) != len(predictions):
        raise ValueError("Input and output IDs differ")
    with dest.open("w") as stream:
        for r in rows:
            text = r["text"]
            corrected = apply(text, checker.suggestions(text, predictions[r["id"]]))
            print(json.dumps({"id": r["id"], "corrected": corrected}), file=stream)


if __name__ == "__main__":
    if sys.argv[1:] == ["--heldout"]:
        compose(
            read(".cache/editor-blind.jsonl"),
            load_predictions(Path(".cache/editor-heldout.jsonl")),
            Path(".cache/editor-inline.jsonl"),
        )
        sys.exit(0)
    path = Path(".cache/study-editor.jsonl")
    compose(
        read(".cache/study.jsonl"),
        load_predictions(Path(".cache/study-web.jsonl")),
        path,
    )
    Path(".cache/editor-full.jsonl").write_text(
        "".join(
            line + "\n"
            for line in path.read_text().splitlines()
            if json.loads(line)["id"].startswith("cweb-")
        )
    )
