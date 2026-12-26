"""Measure unbatched short checks in fresh workers. Run on an otherwise idle host."""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from time import perf_counter

from bench.run import DATA, engine, latency, load_predictions

ENGINES = [
    "hunspell",
    "lightproof",
    "languagetool",
    "hunspell-lt",
    "lt-dec",
    "harper",
    "desktop",
    "review",
    "research",
    "mediapipe",
]


def measure(name):
    samples = list(map(json.loads, (DATA / "technical.jsonl").read_text().splitlines()))
    expected = load_predictions(Path(f".cache/technical-{name}.jsonl"))
    if expected.keys() != {r["id"] for r in samples}:
        raise ValueError(f"{name} reference run missing rows")
    start = perf_counter()
    if name == "mediapipe":
        from baselines.mediapipe_gec import correct as proofread
        from baselines.mediapipe_gec import start as init

        init()

        def correct(text):
            return proofread({"id": "probe", "text": text})[0]["corrected"]
    else:
        correct = engine(name)
    correct("The two models disagree about this example.")
    cold = (perf_counter() - start) * 1000
    for i in range(10):
        correct(f"She have {i + 1} good ideas.")
    times = []
    different = 0
    for r in samples:
        start = perf_counter()
        output = correct(r["text"])
        times.append(1000 * (perf_counter() - start))
        different += expected[r["id"]] != output
    result = dict(
        n=len(times),
        load_and_first_ms=round(cold, 3),
        output_differences=different,
        **latency(times),
    )
    Path(f".cache/timing-{name}.json").write_text(json.dumps(result))
    print(name, result, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", choices=ENGINES)
    args = parser.parse_args()
    if args.worker:
        measure(args.worker)
        return
    results = {}
    for name in ENGINES:
        executable = ".cache/mpenv/bin/python" if name == "mediapipe" else sys.executable
        subprocess.run([executable, "-m", "bench.short_latency", "--worker", name], check=True)
        results[name] = json.loads(Path(f".cache/timing-{name}.json").read_text())
    Path("results/short-latency.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
