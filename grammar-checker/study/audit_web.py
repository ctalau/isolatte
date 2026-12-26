"""Blind a CWEB intervention sample. Score the frozen labels in WebAudit.md."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from bench.audit import digest, render
from bench.outcomes import full_annotations, rate
from bench.run import load_predictions

CACHE = Path(".cache")
HERE = Path(__file__).parent
FILES = {"web": CACHE / "study-web.jsonl", "lt-dec": CACHE / "lt-dec-full.jsonl"}
FROZEN = {
    "editor": HERE / "results/editor.json",
    "web": HERE / "results/web.json",
    "lt-dec": Path("results/standard-lt-dec-full.json"),
}
LABELS = ("helpful", "harmful", "optional", "unclear")
SEED = "cweb-control-audit-20261226"
K = 60


def draw():
    corpus = full_annotations()
    controls = {
        row["id"]: row["text"] for row in corpus if row["refs"] == [row["text"]] * 2
    }
    if len(corpus) != 6845 or len(controls) != 4335:
        raise ValueError("Unexpected CWEB split or references")
    pairs, counts = {}, {}
    for model, path in FILES.items():
        predictions = load_predictions(path)
        if not {r["id"] for r in corpus} <= predictions.keys():
            raise ValueError("Incomplete CWEB predictions")
        changed = [i for i in controls if controls[i] != predictions[i]]
        counts[model] = len(changed)
        if len(changed) < K:
            raise ValueError("Sample exceeds population")
        for i in sorted(changed, key=lambda x: digest(SEED, model, x))[:K]:
            old, new = controls[i], predictions[i]
            key = digest(SEED, i, old, new)
            pair = pairs.setdefault(
                key, {"row": i, "source": old, "proposal": new, "models": []}
            )
            pair["models"].append(model)
    return dict(sorted(pairs.items())), counts, len(controls)


def blind(pairs):
    # Keep both exact strings locally. Inline diffs alone may hide whitespace.
    with (CACHE / "web-audit-blind.jsonl").open("w") as out:
        for i, (key, pair) in enumerate(pairs.items(), 1):
            record = {
                "n": i,
                "id": key,
                "source": pair["source"],
                "proposal": pair["proposal"],
            }
            print(json.dumps(record, ensure_ascii=False), file=out)
    with (CACHE / "web-audit-blind.txt").open("w") as out:
        for i, pair in enumerate(pairs.values(), 1):
            print(i, render(pair), file=out)
    print(f"Blinded {len(pairs)} records under .cache/web-audit-blind.*")


def read_labels(pairs, answers):
    reviews = {}
    for line in answers.read_text().splitlines():
        if line.startswith("| `"):
            key, a, b, rationale = [v.strip() for v in line.strip("|").split("|")]
            key = key.strip("`")
            if (
                key in reviews
                or key not in pairs
                or a not in LABELS
                or b not in LABELS
                or not rationale
            ):
                raise ValueError(f"Bad review row {key}")
            reviews[key] = (a, b)
    if pairs.keys() != reviews.keys():
        raise ValueError("Review does not match the sampled pairs")
    return reviews


def agreement(reviews, binary=False):
    """Exact agreement and unweighted Cohen kappa for two judgments per row."""
    if binary:
        reviews = [(a == "harmful", b == "harmful") for a, b in reviews]
    n = len(reviews)
    agree = sum(a == b for a, b in reviews)
    a_counts = Counter(a for a, _ in reviews)
    b_counts = Counter(b for _, b in reviews)
    expected = sum(a_counts[k] * b_counts[k] for k in a_counts)
    kappa = (agree * n - expected) / (n * n - expected) if expected < n * n else None
    return {"agree": agree, "n": n, "kappa": kappa}


def audit_editor(pairs):
    """Compare exact strings after sampling. Editor never enters the draw."""
    editor = load_predictions(CACHE / "editor-full.jsonl")
    complete = load_predictions(CACHE / "study-editor.jsonl")
    web = load_predictions(FILES["web"])
    corpus = full_annotations()
    if set(editor) != {row["id"] for row in corpus} or any(
        complete[k] != text for k, text in editor.items()
    ):
        raise ValueError("Editor subset differs from the frozen run")
    counts = Counter()
    for row in corpus:
        source, key = row["text"], row["id"]
        if row["refs"] != [source] * 2:
            continue
        if editor[key] == web[key]:
            counts["both left alone" if web[key] == source else "identical change"] += 1
        elif editor[key] == source:
            counts["Web only"] += 1
        elif web[key] == source:
            counts["Editor only"] += 1
        else:
            counts["different change"] += 1
    sample = [p for p in pairs.values() if "web" in p["models"]]
    identical = sum(editor[p["row"]] == p["proposal"] for p in sample)
    print("Editor equals Web in Web sample", identical, "of", len(sample))
    print("Editor and Web controls", dict(counts))


def score(pairs, counts, n, answers):
    for model, path in {**FILES, "editor": CACHE / "study-editor.jsonl"}.items():
        if (
            hashlib.sha256(path.read_bytes()).hexdigest()
            != json.loads(FROZEN[model].read_text())["predictions_sha256"]
        ):
            raise ValueError(f"{model} does not match the published prediction digest")
    labels = read_labels(pairs, answers)
    print("Sampled observation keys", len(pairs))
    print("Distinct inputs", len({p["source"] for p in pairs.values()}))
    print(
        "Distinct text pairs",
        len({(p["source"], p["proposal"]) for p in pairs.values()}),
    )
    print(
        "Pooled agreement", agreement(labels.values()), agreement(labels.values(), True)
    )
    for model, total in counts.items():
        rows = [labels[key] for key, row in pairs.items() if model in row["models"]]
        if len(rows) != K:
            raise ValueError("Incomplete review")
        print(model, f"{total}/{n} controls changed")
        print("Agreement", agreement(rows), agreement(rows, True))
        for reviewer, column in zip("AB", zip(*rows, strict=True), strict=True):
            tally = Counter(column)
            print(reviewer, {v: tally[v] for v in LABELS})
        for label, func in (("both", all), ("either", any)):
            harmful = sum(func(v == "harmful" for v in row) for row in rows)
            interval = rate(harmful, K)["wilson95"]
            print(
                label,
                harmful,
                "per 1,000 controls",
                [round(p * total * 1000 / n, 2) for p in (harmful / K, *interval)],
            )
    audit_editor(pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--score", type=Path, nargs="?", const=HERE / "WebAudit.md")
    args = parser.parse_args()
    pairs, counts, n = draw()
    if args.score:
        score(pairs, counts, n, args.score)
    else:
        blind(pairs)
