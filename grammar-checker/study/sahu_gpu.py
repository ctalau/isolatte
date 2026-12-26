"""Frozen Web and Ensemble, one sentence per call. Only inputs and opaque IDs."""

import argparse
import json
from hashlib import sha256
from pathlib import Path
from time import perf_counter

import numpy as np
import torch

from study.calibration import features
from study.editor import split
from study.guard import PROFILES as FILTERED
from study.guard import Filtered
from study.hosted import PINS, PROFILES, Hosted, quantiles


@torch.inference_mode()
def explain(ensemble, web, text):
    words, _ = split(text)
    batch = [["$START", *words]]
    edits = ensemble.predict(batch)[0]
    accepted = web.predict(batch)[0]
    candidates = []
    for edit in edits:
        i, action, prob = edit
        candidates.append(
            {
                "token": batch[0][i],
                "index": i,
                "action": action,
                "mean_p": prob,
                "score": float(np.dot(web.gate["coefficients"], features(words, edit))),
                "passes": edit in accepted,
            }
        )
    return {
        "text": text,
        "candidates": candidates,
        "output": web.check([text], FILTERED["web"][1])[0],
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--cpu",
        action="store_true",
        help="Run the same BF16 models on a CPU with BF16 support",
    )
    cli.add_argument("--input", type=Path, default=Path("inputs.jsonl"))
    cli.add_argument("--output", type=Path, default=Path("output"))
    args = cli.parse_args()
    device = "cpu" if args.cpu else "cuda"
    source = args.input
    rows = [json.loads(line) for line in source.read_text().splitlines()]
    if not rows or any(set(row) != {"id", "text"} for row in rows):
        raise ValueError("Expected blinded IDs and source strings")
    dest = args.output
    dest.mkdir(exist_ok=True)
    ensemble = Hosted(device)
    for model in PINS:
        ensemble.add(model)
    web = Filtered(device)
    web.members, web.labels = ensemble.members, ensemble.labels
    web.gate = json.loads(Path("study/results/web-gate.json").read_text())
    report = {
        "input_sha256": sha256(source.read_bytes()).hexdigest(),
        "n": len(rows),
        "device": device,
        "gpu": None if args.cpu else torch.cuda.get_device_name(),
        "torch": torch.__version__,
        "threshold": web.gate["threshold"],
    }
    for name, model, policy in (
        ("web", web, FILTERED["web"][1]),
        ("ensemble", ensemble, PROFILES["ensemble"][1]),
    ):
        for _ in range(5):
            model.check(["The books is here."], policy)
        times = []
        with (dest / (name + ".jsonl")).open("w") as out:
            for i, row in enumerate(rows):
                start = perf_counter()
                corrected = model.check([row["text"]], policy)[0]
                times.append(1000 * (perf_counter() - start))
                print(json.dumps({"id": row["id"], "corrected": corrected}), file=out)
                if i % 100 == 0:
                    print(name, i, flush=True)
        report[name] = {"service_ms": quantiles(times), "abstained_passes": model.skips}
    report["examples"] = [
        explain(ensemble, web, t)
        for t in (
            "She go to school every day.",
            "The results is ready.",
            "I have lived here since five years.",
            "The LLMs is ready.",
            "We need to discusses the results.",
            "I think it works well.",
            "He explained me the problem.",
            "She has many book.",
            "Yesterday I go to the store.",
            "I like this feature but it takes time.",
            "We shipped the update on Friday.",
        )
    ]
    (dest / "trace.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Completed", len(rows), flush=True)


if __name__ == "__main__":
    main()
