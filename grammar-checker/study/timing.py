"""Fresh Linux processes. Measure a warm JSONL round trip including process pipes."""

import json
import platform
import subprocess
import sys
import time
from pathlib import Path
from statistics import mean

from bench.paragraphs import paragraphs
from bench.run import cases, latency, load_predictions
from study.inputs import read


def memory(pid):
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(("VmHWM:", "VmRSS:")):
            key, size, units = line.split()
            assert units == "kB"
            fields[key[:-1]] = int(size) * 1024
    return fields


def stats(times):
    return {"n": len(times), "mean_ms": round(mean(times), 3), **latency(times)}


def run(name):
    mixed = name == "mixed"
    name = "quiet" if mixed else name
    short = read("bench/data/technical.jsonl")
    writer = cases("writer")
    paragraphs_by_id = [p["sentence_ids"] for p in paragraphs()]
    corpus = {x["id"]: x["text"] for x in cases("conll14")}
    saved = load_predictions(Path(".cache/study-" + name + ".jsonl"))
    paragraph_saved = (
        load_predictions(Path(".cache/study-compact.jsonl")) if mixed else saved
    )
    start = time.perf_counter()
    with subprocess.Popen(
        [sys.executable, "-m", "study.desktop", name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as worker:

        def call(text, review=False):
            worker.stdin.write(
                json.dumps(
                    {
                        "id": "input",
                        "text": text,
                        **({"review": True} if review else {}),
                    }
                )
                + "\n"
            )
            worker.stdin.flush()
            return json.loads(worker.stdout.readline())["corrected"]

        call("I am ready.")
        first_ms = 1000 * (time.perf_counter() - start)
        for t in writer[60:70]:
            call(t["text"])
        warm = memory(worker.pid)
        durations = []
        mismatches = 0
        for row in short:
            t = time.perf_counter()
            value = call(row["text"])
            durations.append(1000 * (time.perf_counter() - t))
            mismatches += int(value != saved[row["id"]])
        replay = []
        for r in writer[:24:2]:
            for end in range(1, len(r["text"]) + 1):
                t = time.perf_counter()
                call(r["text"][:end])
                replay.append(1000 * (time.perf_counter() - t))
        paras = []
        for group in paragraphs_by_id:
            t = time.perf_counter()
            for key in group:
                value = call(corpus[key], review=mixed)
                mismatches += int(value != paragraph_saved[key])
            paras.append(1000 * (time.perf_counter() - t))
        final = memory(worker.pid)
        worker.stdin.close()
        if worker.wait(30):
            raise RuntimeError("Unexpected worker exit")
    from study.desktop import PROFILES

    root = Path(".cache/int8-" + PROFILES[name][0])
    sizes = {
        f: (root / f).stat().st_size
        for f in ("model.onnx", "weights.bin", "tokenizer.json", "config.json")
    }
    if name in {"assist", "quiet"}:
        sizes["gate.json"] = Path("study/results/gate.json").stat().st_size
    name = "mixed" if mixed else name
    report = {
        "name": name,
        "platform": platform.platform(),
        "first_reply_ms": round(first_ms, 2),
        "warm_bytes": warm,
        "end_bytes": final,
        "files": sizes,
        "artifacts_bytes": sum(sizes.values()),
        "short": stats(durations),
        "prefixes": stats(replay),
        "paragraphs": stats(paras),
        "output_differences": mismatches,
    }
    print(report, flush=True)
    Path(f"study/results/{name}-worker.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )


if __name__ == "__main__":
    for name in sys.argv[1:]:
        run(name)
