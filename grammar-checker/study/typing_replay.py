"""Stress the editing client with a pause after every character of the holdout."""

import json
import math
import resource
from pathlib import Path
from time import perf_counter

from bench.run import load_predictions
from checker import _sentences
from checker.edits import apply
from checker.inline import Inline
from study.editor_eval import read


def latency(samples):
    return {
        f"p{q}_ms": round(sorted(samples)[math.ceil(len(samples) * q / 100) - 1], 4)
        for q in (50, 95, 99)
    }


def run(rows, raw, expected):
    by_text = {x["text"]: raw[x["id"]] for x in rows}
    submitted = []

    def replay(batch):
        # Intermediate fragments lack GPU predictions. Count their requests only.
        submitted.extend(batch)
        return [by_text.get(text, text) for text in batch]

    client = Inline(predict=replay)
    premature = 0
    early_rows = 0
    duplicate = 0
    checked = 0
    ignored = 0
    partial = []
    finished = []
    repeats = []
    for row in rows:
        text = row["text"]
        start = len(submitted)
        for i in range(1, len(text)):
            t = perf_counter()
            client.check(text[:i], typing=True, cursor=i)
            partial.append((perf_counter() - t) * 1000)
        early = len(submitted) - start
        premature += early
        early_rows += early > 0
        t = perf_counter()
        issues = client.check(text, typing=True, cursor=len(text))
        finished.append((perf_counter() - t) * 1000)
        mark = len(submitted)
        t = perf_counter()
        assert client.check(text, typing=True) == issues
        repeats.append((perf_counter() - t) * 1000)
        duplicate += len(submitted) - mark
        if list(_sentences(text)) == [(0, text)]:
            if apply(text, issues) != expected[row["id"]]:
                raise ValueError(f"Mismatch on {row['id']}")
            checked += 1
            if issues:
                client.ignore(issues[0]["id"])
                assert client.check(text, typing=True) == issues[1:]
                ignored += 1
    return {
        "inputs": len(rows),
        "prefixes": len(partial),
        "premature_sentence_submissions": premature,
        "inputs_with_premature_submission": early_rows,
        "completed_sentence_submissions": len(submitted) - premature,
        "duplicate_submissions": duplicate,
        "matching_single_sentence_results": checked,
        "excluded_due_to_segmentation": len(rows) - checked,
        "dismissals_verified": ignored,
        "partial": latency(partial),
        "finished": latency(finished),
        "repeat": latency(repeats),
        "peak_process_mib": round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2
        ),
    }


if __name__ == "__main__":
    data = run(
        read(".cache/editor-blind.jsonl"),
        load_predictions(Path(".cache/editor-heldout.jsonl")),
        load_predictions(Path(".cache/editor-inline.jsonl")),
    )
    print(data)
    Path("study/results/typing-replay.json").write_text(
        json.dumps(data, indent=2) + "\n"
    )
