"""Opt-in TypeSafe Jev 1.16 sentence decisions over public evaluation inputs."""

import argparse
import fcntl
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

from bench.luna import fingerprint
from bench.run import DATA, cases, latency

CACHE = Path(".cache/jev")
MODEL = "typesafe/jev-1.16"
PINNED = MODEL + "-20261216"
ENDPOINT = "https://openrouter.ai/api/v1/decisions"
RATE = 21  # nanodollars per input token
UNIT = 10**9
THREAD = threading.local()


def payload(text):
    return {
        "model": MODEL,
        "state": {"sentence": text},
        "questions": {
            "q": {
                "type": "noul",
                "instructions": "Does the English sentence contain a clear grammar, spelling or punctuation error?",
                "criteria": {
                    "true": "The sentence needs a correction.",
                    "false": "The sentence can be left unchanged. Ignore stylistic preferences.",
                },
            }
        },
        "provider": {
            "only": ["typesafe"],
            "allow_fallbacks": False,
            "max_price": {"prompt": "0.021", "completion": "0", "request": "0"},
        },
    }


def inputs():
    rows = cases("writer") + list(
        map(json.loads, (DATA / "technical.jsonl").read_text().splitlines())
    )
    for key in ["cweb", "conll14", "jfleg"]:
        rows.extend(cases(key))
    if len(rows) != 4279 or len({r["id"] for r in rows}) != len(rows):
        raise ValueError("Unexpected evaluation set")
    return [{"id": r["id"], "text": r["text"]} for r in rows]


def reserve(body):
    # JSON bytes conservatively bound text tokens. Leave an extra 1,024 for provider framing.
    return (len(json.dumps(body).encode()) + 1024) * RATE


def check_price():
    import requests

    response = requests.get(
        "https://openrouter.ai/api/v1/models?output_modalities=decisions", timeout=30
    )
    response.raise_for_status()
    (model,) = [r for r in response.json()["data"] if r["id"] == MODEL]
    price = model["pricing"]
    if (
        model["canonical_slug"] != PINNED
        or Decimal(price["prompt"]) * UNIT != RATE
        or Decimal(price["completion"])
        or Decimal(price.get("request", "0"))
    ):
        raise RuntimeError("Model or price changed. Review before running.")


def open_run(stream, limit):
    """Exclusive ledger. All dispatches including interruptions count against the cap."""
    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    stream.seek(0)
    records = [json.loads(line) for line in stream]
    used = sum(r["reserved"] for r in records)
    done = {r["id"]: r for r in records if "p" in r}
    lock = threading.Lock()

    def book(item):
        nonlocal used
        with lock:
            if used + item["reserved"] > limit:
                raise RuntimeError("Jev reservation limit reached")
            print(json.dumps(item), file=stream, flush=True)
            used += item["reserved"]
            records.append(item)
            if "p" in item:
                done[item["id"]] = item

    return records, done, book


def parse(obj, ceiling):
    if obj["provider"] != "TypeSafe" or obj["model"] not in (MODEL, PINNED):
        raise ValueError("Unexpected Jev route")
    usage = obj["usage"]
    charge = Decimal(str(usage["cost"])) * UNIT
    if charge != int(charge) or not 0 <= charge <= min(ceiling, RATE * usage["input_tokens"]):
        raise ValueError("Unexpected Jev pricing")
    answer = obj["answers"]["q"]
    if (
        answer["type"] != "noul"
        or type(answer["noul"]) not in (float, int)
        or not 0 <= answer["noul"] <= 1
    ):
        raise ValueError("No valid Jev decision")
    return {
        "model": obj["model"],
        "p": answer["noul"],
        "cost": int(charge),
        "input": usage["input_tokens"],
        "output": usage["output_tokens"],
    }


def dispatch(row, workers, book):
    import requests

    if not hasattr(THREAD, "session"):
        THREAD.session = requests.Session()
    body = payload(row["text"])
    amount = reserve(body)
    info = {"id": row["id"], "hash": fingerprint(body), "workers": workers}
    book({**info, "reserved": amount})
    start = time.perf_counter()
    resp = THREAD.session.post(
        ENDPOINT,
        headers={"Authorization": "Bearer " + os.environ["OPENROUTER_API_KEY"]},
        json=body,
        timeout=(10, 60),
        allow_redirects=False,
    )
    ms = round(1000 * (time.perf_counter() - start), 3)
    resp.raise_for_status()
    details = parse(resp.json(), amount)
    book({**info, "reserved": 0, "ms": ms, **details})


def write_report(records, done, rows):
    data = [done[r["id"]] for r in rows]
    output = Path(".cache/jev.jsonl")
    output.write_text(
        "".join(json.dumps({k: x[k] for k in ("id", "p", "ms")}) + "\n" for x in data)
    )
    report = {
        "model": sorted({r["model"] for r in data}),
        "provider": "TypeSafe via OpenRouter",
        "endpoint": ENDPOINT,
        "question": payload("")["questions"]["q"],
        "usd_per_million_input": RATE / 1000,
        "usd_per_million_output": 0,
        "attempts": sum(r["reserved"] > 0 for r in records),
        "reserved_usd": sum(r["reserved"] for r in records) / UNIT,
        "n": len(data),
        "recorded_usd": sum(r["cost"] for r in data) / UNIT,
        "input_tokens": sum(r["input"] for r in data),
        "output_tokens": sum(r["output"] for r in data),
        "by_concurrency": {},
    }
    for workers in sorted({x["workers"] for x in data}):
        times = [r["ms"] for r in data if r["workers"] == workers]
        report["by_concurrency"][workers] = {"n": len(times), **latency(times)}
    Path("results").mkdir(exist_ok=True)
    Path("results/jev-usage.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Completed", report["n"], "cases. USD", report["recorded_usd"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--spend",
        required=True,
        type=Decimal,
        help="Cumulative USD reservation limit, at most 0.20",
    )
    parser.add_argument("--workers", type=int, default=8, choices=range(1, 13))
    parser.add_argument(
        "--probe", action="store_true", help="Run or reuse only the first item, no summary"
    )
    args = parser.parse_args()
    if not args.spend.is_finite() or not 0 < args.spend <= Decimal("0.20"):
        parser.error("Choose a positive reservation ceiling up to $0.20")
    rows = inputs()
    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / "ledger.jsonl").open("a+") as stream:
        records, done, book = open_run(stream, int(args.spend * UNIT))
        for row in rows:
            prior = done.get(row["id"])
            if prior and prior["hash"] != fingerprint(payload(row["text"])):
                raise ValueError("Cached request hash mismatch")
        if len(done) != len(rows):
            if not os.environ.get("OPENROUTER_API_KEY"):
                raise RuntimeError("Missing OPENROUTER_API_KEY")
            check_price()
        if rows[0]["id"] not in done:
            dispatch(rows[0], 1, book)
        first = done[rows[0]["id"]]
        print(
            "Verified",
            first["model"],
            "tokens",
            first["input"],
            "cost USD",
            first["cost"] / UNIT,
            flush=True,
        )
        if args.probe:
            return
        pending = [r for r in rows if r["id"] not in done]
        with ThreadPoolExecutor(args.workers) as pool:
            step = args.workers * 4
            for i in range(0, len(pending), step):
                list(pool.map(lambda row: dispatch(row, args.workers, book), pending[i : i + step]))
                if i % (step * 10) == 0:
                    print(len(done), "of", len(rows), flush=True)
        write_report(records, done, rows)


if __name__ == "__main__":
    main()
