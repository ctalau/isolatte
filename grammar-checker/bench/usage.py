"""Aggregate completed Luna requests, without credentials or per-input text."""

import json
from collections import Counter
from math import ceil
from pathlib import Path
from statistics import mean

from bench.luna import CACHE, MODEL, PRICE, PROMPT, groups, read_group
from bench.run import latency
from bench.standard import full_cweb


def percentiles(values, places=9):
    ordered = sorted(values)
    return {f"p{p}": round(ordered[ceil(len(values) * p / 100) - 1], places) for p in (50, 95, 99)}


def summarize(data):
    costs = [r["usd"] for r in data]
    return dict(
        n=len(data),
        workers=dict(Counter(r["workers"] for r in data)),
        fallbacks=sum(r["fallback"] for r in data),
        tokens={k: sum(r[k] for r in data) for k in ("prompt", "cached", "completion")},
        total_usd=round(sum(costs), 9),
        mean_usd=round(mean(costs), 9),
        usd=percentiles(costs),
        **latency([r["ms"] for r in data]),
    )


def paired(rows, whole, parts):
    words = [len(r["text"].split()) for r in rows]
    separate = [[parts[k] for k in r["sentence_ids"]] for r in rows]
    sent_costs = [sum(x["usd"] for x in group) for group in separate]
    unit = summarize([whole[r["id"]] for r in rows])
    return {
        "words": dict(
            mean=round(mean(words), 2), min=min(words), max=max(words), **percentiles(words)
        ),
        "paragraph": unit,
        "usd_per_thousand": round(1000 * unit["total_usd"] / len(rows), 6),
        "sentences": summarize([x for group in separate for x in group]),
        "split_usd_per_paragraph": dict(mean=round(mean(sent_costs), 9), **percentiles(sent_costs)),
        "saving_percent": round(100 * (1 - unit["total_usd"] / sum(sent_costs)), 2),
    }


def main():
    dataset = groups()
    ids = {r["id"] for r in dataset["sentences"]}
    if (CACHE / "cweb-extra").exists():
        dataset["cweb-extra"] = [r for r in full_cweb() if r["id"] not in ids]
    results = {name: read_group(name, rows) for name, rows in dataset.items()}
    for name, rows in dataset.items():
        if len(results[name]) != len(rows):
            raise ValueError(f"{name} incomplete")
    paid = [r for group in results.values() for r in group.values()]
    ledger = list(map(json.loads, (CACHE / "reservations.jsonl").read_text().splitlines()))
    report = {
        "model": MODEL,
        "provider": "OpenAI via OpenRouter",
        "prompt": PROMPT,
        "reasoning": "none",
        "usd_per_million": PRICE,
        "attempts": len(ledger),
        "unmatched_attempts": len(ledger) - len(paid),
        "total_recorded_usd": round(sum(r["usd"] for r in paid), 9),
        "groups": {name: summarize(list(values.values())) for name, values in results.items()},
    }
    bins = {
        "all": (0, 10000),
        "up_to_50": (0, 50),
        "51_to_100": (50, 100),
        "over_100": (100, 10000),
    }
    report["paired"] = {
        name: paired(
            [r for r in dataset["paragraphs"] if lo < len(r["text"].split()) <= hi],
            results["paragraphs"],
            results["sentences"],
        )
        for name, (lo, hi) in bins.items()
    }
    Path("results/luna-usage.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["paired"]["all"])
    print("Total measured USD", report["total_recorded_usd"])


if __name__ == "__main__":
    main()
