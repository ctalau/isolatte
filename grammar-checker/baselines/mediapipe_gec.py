"""Offline batch-one Google MediaPipe Text Proofreader comparator.

Run with --download once. Benchmark JSONL rows require id and text.
Google's standalone model is distributed under the Gemma terms. This
comparison does not exercise the Google Docs product.
"""

import argparse
import atexit
import hashlib
import json
import shutil
import sys
import tempfile
from functools import cache
from multiprocessing import get_context
from pathlib import Path
from time import perf_counter
from urllib.request import urlopen

MODEL = (
    Path(__file__).resolve().parents[1]
    / ".cache/mediapipe/proofread_quant_200m.litertlm"
)
REVISION = "7f5d1124f2adc535113f671268eca8c5b65df77e"
SHA256 = "2caa317d5a6f951af6e437edce3bb3a9fdedc85a7a8c2a8fcaec96318d7708cc"
URL = f"https://huggingface.co/litert-community/MediaPipe-TextProofreader-200M/resolve/{REVISION}/{MODEL.name}"


def verified(path):
    if not path.is_file():
        return False
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() == SHA256


def download():
    if verified(MODEL):
        return
    MODEL.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=MODEL.parent) as tmp:
        target = Path(tmp) / MODEL.name
        with urlopen(URL, timeout=120) as source, target.open("wb") as out:
            shutil.copyfileobj(source, out)
        if not verified(target):
            raise ValueError("Unexpected Text Proofreader checkpoint")
        target.replace(MODEL)


@cache
def start():
    # Initialize on the first job in each worker so startup errors propagate
    # to the parent instead of triggering repeated process restarts.
    import mediapipe as mp

    options = mp.tasks.text.TextProofreaderOptions(
        base_options=mp.tasks.BaseOptions(model_asset_path=str(MODEL)),
        max_num_tokens=4096,
        cache_dir=str(MODEL.parent),
    )
    reader = mp.tasks.text.TextProofreader.create_from_options(options)
    atexit.register(reader.close)
    reader.proofread("The file is ready.")
    return reader


def correct(row):
    reader = start()
    t = perf_counter()
    try:
        result = reader.proofread(row["text"])
    except (RuntimeError, UnicodeDecodeError) as err:
        if isinstance(err, RuntimeError) and "Low quality output" not in str(err):
            raise
        elapsed = (perf_counter() - t) * 1000
        print(
            f"Skipped correction for {row['id']} ({err})", file=sys.stderr, flush=True
        )
        return {"id": row["id"], "corrected": row["text"]}, round(elapsed, 3)
    elapsed = (perf_counter() - t) * 1000
    if not result.done or result.proofread_text is None:
        raise RuntimeError(f"No response for {row['id']}")
    return {"id": row["id"], "corrected": result.proofread_text}, round(elapsed, 3)


def run(source, output, workers, resume):
    rows = [
        json.loads(line) for line in source.read_text(encoding="utf-8").splitlines()
    ]
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("Input IDs must be unique")
    timings = output.with_suffix(".ms.jsonl")
    if len({source.resolve(), output.resolve(), timings.resolve()}) != 3:
        raise ValueError("Input, output and timing files must be separate")
    started = perf_counter()
    skip = 0
    if resume:
        completed = [json.loads(line)["id"] for line in output.read_text().splitlines()]
        timed = [json.loads(line)["id"] for line in timings.read_text().splitlines()]
        skip = len(completed)
        if completed != timed or completed != [row["id"] for row in rows[:skip]]:
            raise ValueError("Incomplete or inconsistent output to resume from")
    mode = "a" if resume else "w"
    with (
        get_context("spawn").Pool(workers) as pool,
        output.open(mode, encoding="utf-8") as out,
        timings.open(mode, encoding="utf-8") as ts,
    ):
        for n, (record, ms) in enumerate(pool.imap(correct, rows[skip:]), skip + 1):
            print(json.dumps(record), file=out, flush=True)
            print(json.dumps({"id": record["id"], "ms": ms}), file=ts, flush=True)
            if n % 100 == 0 or n == len(rows):
                print(
                    f"{n}/{len(rows)} after {perf_counter() - started:.1f} s",
                    flush=True,
                )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--download", action="store_true", help="Fetch and verify the pinned checkpoint"
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Continue a partial run with unchanged input and matching prediction and timing IDs",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="CPU processes, one model instance per worker",
    )
    parser.add_argument("source", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    if args.download:
        download()
    if not verified(MODEL):
        parser.error("Use --download to prepare the pinned checkpoint")
    if args.source and args.output:
        run(args.source, args.output, args.workers, args.resume)
    elif not args.download or args.source or args.output:
        parser.error("Supply both input and output JSONL paths")


if __name__ == "__main__":
    main()
