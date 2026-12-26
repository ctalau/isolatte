"""Paired technical outcomes, raw CWEB change rates and a separate binary decision probe."""

import json
from math import sqrt
from pathlib import Path
from statistics import mean

from bench.data.fetch import CWEB, fetch
from bench.run import CORPORA, DATA, cases, load_predictions
from bench.standard import full_cweb, require_all, rows

ANN = [
    "77611707ee0b5ecf315a2e29ab01d621e5342b56fedc3922a9e6739e080dc9b4",
    "e4f3398dfec39979ddfc6c013de40c00bb42f989bfcd3ec2b970a5082133cd81",
    "6e5cae55bb8bdcd9dfbf6818147dee4ca7ef1bb911be3a126691924ec90d0775",
    "02a467a693e83602b9642de721575a45f3df1b142e9e28c975fbdf4f0d166d30",
]


def full_annotations():
    columns = [
        fetch(f"{CWEB}/CWEB-{split}.test.ann{n}", ANN[2 * i + n - 1]).decode().splitlines()
        for i, split in enumerate(("G", "S"))
        for n in (1, 2)
    ]
    return [
        dict(row, refs=[a, b])
        for row, a, b in zip(
            full_cweb(), columns[0] + columns[2], columns[1] + columns[3], strict=True
        )
    ]


def rate(k, n):
    """Wilson 95% score interval, a scale check under independent row sampling."""
    z = 1.959963984540054
    p = k / n
    offset = z * z / n
    center = (p + offset / 2) / (1 + offset)
    half = z * sqrt((p * (1 - p) + offset / 4) / n) / (1 + offset)
    return {
        "count": k,
        "n": n,
        "rate": round(p, 6),
        "wilson95": [round(max(0, center - half), 6), round(min(1, center + half), 6)],
    }


def technical(rows, output, lt):
    modified = [r for r in rows if r["text"] not in r["refs"]]
    clean = [r for r in rows if r["text"] in r["refs"]]
    systems = {r["id"] for r in modified if output[r["id"]] in r["refs"]}
    baseline = {r["id"] for r in modified if lt[r["id"]] in r["refs"]}
    return {
        "exact": rate(len(systems), len(modified)),
        "apostrophe_normalized": rate(
            sum(
                output[r["id"]].replace("’", "'") in [s.replace("’", "'") for s in r["refs"]]
                for r in modified
            ),
            len(modified),
        ),
        "clean_changed": rate(sum(output[r["id"]] != r["text"] for r in clean), len(clean)),
        "both_fixed": len(systems & baseline),
        "system_only": len(systems - baseline),
        "lt_6_8_only": len(baseline - systems),
        "neither": len(modified) - len(baseline | systems),
    }


def auc(positive, negative):
    # Probability that a random positive outranks a random negative, half weight for ties.
    import bisect

    neg = sorted(negative)
    return round(
        sum(bisect.bisect_left(neg, x) + bisect.bisect_right(neg, x) for x in positive)
        / (2 * len(positive) * len(neg)),
        6,
    )


def detection(rows, scores):
    positive = [scores[r["id"]] for r in rows if r["text"] not in r["refs"]]
    negative = [scores[r["id"]] for r in rows if all(r["text"] == ref for ref in r["refs"])]
    tp = sum(p >= 0.5 for p in positive)
    fp = sum(p >= 0.5 for p in negative)
    return {
        "tp": tp,
        "fp": fp,
        "fn": len(positive) - tp,
        "tn": len(negative) - fp,
        "excluded": len(rows) - len(positive) - len(negative),
        "auroc": auc(positive, negative),
        "balanced_accuracy": round(mean([tp / len(positive), 1 - fp / len(negative)]), 6),
    }


def score_decisions(records, datasets):
    scores = {r["id"]: r["p"] for r in records}
    expected = {r["id"] for values in datasets.values() for r in values}
    if (
        scores.keys() != expected
        or len(scores) != len(records)
        or not all(0 <= p <= 1 for p in scores.values())
    ):
        raise ValueError("Invalid decision file")
    return {key: detection(ds, scores) for key, ds in datasets.items()}


def decisions(tech):
    datasets = {c: cases(c) for c in CORPORA}
    datasets["technical"] = tech
    models = {name: list(rows(Path(f".cache/{name}.jsonl"))) for name in ("bekko", "jev")}
    if Path("results/kev-gpu.json").exists():
        for r in rows(Path(".cache/kev-raw.jsonl")):
            models.setdefault(r["model"], []).append(r)
        runs = json.loads(Path("results/kev-gpu.json").read_text())["runs"]
        expected = {run["model"].split("/")[-1].split("@")[0] for run in runs}
        if models.keys() != {"bekko", "jev"} | expected:
            raise ValueError("Missing or unexpected Kev model")
    return {name: score_decisions(records, datasets) for name, records in models.items()}


def change_decisions(name, tech):
    # A full-string change is a sentence-level proxy for interventions. No span credit.
    samples = {k: cases(k) for k in CORPORA}
    samples["technical"] = tech
    outputs = load_predictions(Path(f".cache/{name}.jsonl"))
    outputs.update(load_predictions(Path(f".cache/technical-{name}.jsonl")))
    metrics = {}
    for key, ds in samples.items():
        binary = {r["id"]: int(r["text"] != outputs[r["id"]]) for r in ds}
        metrics[key] = detection(ds, binary)
        del metrics[key]["auroc"]
    return metrics


def main():
    tech = list(rows(DATA / "technical.jsonl"))
    lt = load_predictions(Path(".cache/technical-languagetool.jsonl"))
    outcome = {
        "technical": {},
        "cweb_full": {},
        "decisions": decisions(tech),
        "sentence_changes": {},
    }
    saved = json.loads(Path("results/technical.json").read_text())["engines"]
    for name in sorted(saved):
        pred = load_predictions(Path(f".cache/technical-{name}.jsonl"))
        require_all(pred, tech, "tech-")
        pair = technical(tech, pred, lt)
        if (
            saved[name]["fixed"] != pair["exact"]["count"]
            or saved[name]["clean_changed"] != pair["clean_changed"]["count"]
        ):
            raise ValueError(f"{name} technical outcomes changed")
        outcome["technical"][name] = pair
        outcome["sentence_changes"][name] = change_decisions(name, tech)
    full = full_annotations()
    clean = [r for r in full if all(s == r["text"] for s in r["refs"])]
    for path in sorted(Path("results").glob("standard-*-full.json")):
        name = json.loads(path.read_text())["engine"]
        pred = load_predictions(Path(f".cache/{name}-full.jsonl"))
        require_all(pred, full, "cweb-")
        old = load_predictions(Path(f".cache/{name}.jsonl"))
        if any(old[r["id"]] != pred[r["id"]] for r in cases("cweb")):
            raise ValueError(f"{name} CWEB outputs changed for overlapping rows")
        outcome["cweb_full"][name] = rate(
            sum(pred[r["id"]] != r["text"] for r in clean), len(clean)
        )
    Path("results/outcomes.json").write_text(json.dumps(outcome, indent=2) + "\n")
    print(outcome["decisions"])
    print(outcome["cweb_full"])


if __name__ == "__main__":
    main()
