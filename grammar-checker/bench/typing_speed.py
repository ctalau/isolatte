"""Measure serial calls on distinct sentences and on a growing document."""

import argparse
import json
import platform
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter

from bench.run import cases, latency


def measure(worker):
    def call(text, typing):
        start = perf_counter()
        worker.stdin.write(json.dumps({"text": text, "typing": typing}) + "\n")
        worker.stdin.flush()
        result = json.loads(worker.stdout.readline())
        if "error" in result or "edits" not in result:
            raise RuntimeError(result)
        return 1000 * (perf_counter() - start)

    call("The cat sits on the mat.", False)
    start = perf_counter()
    # Preload the last 30 cases so the initial cached document does not overlap
    # with the first 12 sentences used for the simulated keystrokes.
    writer = [r["text"] for r in cases("writer")]
    prefix = "\n".join(writer[-30:]) + "\n"
    call(prefix, False)
    initial_document = (perf_counter() - start) * 1000
    times = []
    # Type distinct lines into the same text area. One synchronous round trip
    # per character, including a full JSON response of the current suggestions.
    for sentence in writer[0:24:2]:
        for end in range(1, len(sentence) + 1):
            times.append(call(prefix + sentence[:end], True))
        prefix += sentence + "\n"

    return {
        "preload_30_ms": round(initial_document, 2),
        "keystrokes": dict(n=len(times), **latency(times)),
        # Start a new worker in main() for independent sentence timings.
        "end_document_chars": len(prefix),
    }


def test_sentences(worker):
    times = []
    for row in cases("writer"):
        start = perf_counter()
        worker.stdin.write(json.dumps({"text": row["text"]}) + "\n")
        worker.stdin.flush()
        response = json.loads(worker.stdout.readline())
        assert "edits" in response
        times.append(1000 * (perf_counter() - start))
    return dict(n=len(times), **latency(times))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Test the extracted Linux build")
    parser.add_argument("--mode", default="desktop", choices=["desktop", "research", "review"])
    args = parser.parse_args()
    name = "linux" if args.binary else args.mode
    command = (
        [str(args.binary.resolve())]
        if args.binary
        else [sys.executable, "-m", "checker", "--mode", name]
    )
    report = {"engine": name, "platform": platform.platform()}
    with tempfile.TemporaryDirectory() as work:
        for runner in [test_sentences, measure]:
            start = perf_counter()
            with subprocess.Popen(
                command + ["--jsonl", "--dictionary", str(Path(work) / "words")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as worker:
                try:
                    worker.stdin.write('{"text":"She have a new idea."}\n')
                    worker.stdin.flush()
                    response = json.loads(worker.stdout.readline())
                    assert "edits" in response
                    startup = round(1000 * (perf_counter() - start), 2)
                    if runner == test_sentences:
                        report["first_response_ms"] = startup
                        report["writer"] = runner(worker)
                    else:
                        report.update(runner(worker))
                finally:
                    worker.stdin.close()
                if worker.wait(timeout=20):
                    raise RuntimeError("Checker process failed")
    report["max_rss_kib_linux"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(report)
    Path(f"results/{name}-latency.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
