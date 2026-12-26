"""Measure sequential live wall time including dictionary work and both calls."""

import json
import random
import time
from pathlib import Path

from baselines.office import Hunspell
from study.deep_review import CRITIC, check, samples


def review(text, hun):
    start = time.perf_counter()
    first = check(text)
    prompt = json.dumps(
        {
            "original": text,
            "draft": first["corrected"],
            "guesses": [
                [text[e["start"] : e["end"]], e["replacement"]] for e in hun.check(text)
            ],
        }
    )
    second = check(prompt, CRITIC)
    return second["corrected"], {
        "first_ms": first["ms"],
        "total_ms": 1000 * (time.perf_counter() - start),
        "usd": first["usd"] + second["usd"],
    }


if __name__ == "__main__":
    rows = samples()
    hun = Hunspell()
    chosen = rows[500:528] + random.Random(7).sample(rows[528:], 30)
    random.Random(99).shuffle(chosen)
    with Path(".cache/probe-deep.jsonl").open("w") as f:
        for r in chosen:
            _, stats = review(r["text"], hun)
            print(json.dumps(dict(id=r["id"], **stats)), file=f, flush=True)
