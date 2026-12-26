"""Blind, warm batch-one runs for the technical editing test."""

import json
import math
import resource
import sys
import time
from pathlib import Path


def read(path):
    return [json.loads(row) for row in Path(path).read_text().splitlines()]


def filtered_lt():
    """Give LanguageTool the same client and silence unrecognized words."""
    from baselines.languagetool import LanguageTool
    from checker.edits import apply, select
    from checker.inline import Inline

    lt = LanguageTool(snapshot=True)
    lt.tool.disableRule("MORFOLOGIK_RULE_EN_US")
    client = Inline()

    def correct(text):
        output = apply(text, select(text, lt.check(text)))
        return apply(text, client.suggestions(text, output))

    return correct


def run(name):
    gpu = name == "heldout"
    if gpu:
        import torch

        from study.serve import load

        model = load("web", [])

        @torch.inference_mode()
        def correct(text):
            return model([text])[0]

        dest = Path("output/heldout")
        source = "inputs.jsonl"
    else:
        from bench.run import engine

        correct = filtered_lt() if name.startswith("lt-inline") else engine(name)
        dest = Path(".cache/editor-" + name)
        source = ".cache/editor-blind.jsonl"
        if name == "lt-inline-full":
            source = ".cache/study.jsonl"
            dest = Path(".cache/study-lt-inline")
    dest.parent.mkdir(exist_ok=True)
    for _ in range(10):
        correct("She have three good ideas.")
    times = []
    with dest.with_suffix(".jsonl").open("w") as stream:
        for i, row in enumerate(read(source)):
            start = time.perf_counter()
            corrected = correct(row["text"])
            times.append(1000 * (time.perf_counter() - start))
            print(json.dumps({"id": row["id"], "corrected": corrected}), file=stream)
            if i % 200 == 0:
                print(i, flush=True)
    stats = {
        "n": len(times),
        "peak_rss_mib": round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1
        ),
    }
    for q in (50, 95, 99):
        stats[f"p{q}_ms"] = round(sorted(times)[math.ceil(len(times) * q / 100) - 1], 3)
    if gpu:
        stats.update(
            gpu=torch.cuda.get_device_name(),
            allocated_mib=round(torch.cuda.max_memory_allocated() / 2**20, 1),
            torch=torch.__version__,
        )
    print(stats)
    dest.with_suffix(".json").write_text(json.dumps(stats, indent=2) + "\n")


if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "heldout")
