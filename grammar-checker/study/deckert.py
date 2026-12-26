"""Score the published target positions without distributing the paper text."""

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path

from bench.run import load_predictions
from checker import _sentences
from checker.edits import apply
from checker.inline import Inline, difference
from study.deckert_input import INPUT_SHA256
from study.sahu_score import CACHE, RESULTS, checksum, paths, read

INPUT = CACHE / "deck-input.jsonl"
JOINT = CACHE / "paper-input.jsonl"
KEY = RESULTS / "deckert-offsets.json"
PROFILES = ("editor", "ensemble", "web")


def digest(text):
    return sha256(" ".join(text.replace("’", "'").split()).encode()).hexdigest()[:24]


def paragraphs():
    if checksum(INPUT) != INPUT_SHA256:
        raise ValueError("Unexpected Deckert input")
    return {r["id"]: r["text"] for r in read(INPUT)}


def export():
    rows = []
    for pid, text in paragraphs().items():
        for offset, sentence in _sentences(text):
            rows.append({"id": f"{pid}-{offset}", "text": sentence})
    data = "".join(json.dumps(r) + "\n" for r in rows).encode()
    (CACHE / "deck-blind.jsonl").write_bytes(data)
    JOINT.write_bytes(paths("blind").read_bytes() + data)


def encode_annotations():
    # One-time extraction of offsets and answer digests from the annotated figures.
    corpus = paragraphs()
    raw = json.loads((CACHE / "deck-targets.json").read_text())
    key = defaultdict(list)
    for name, obj in raw.items():
        for item in obj["variants"].values():
            pid = item["paragraph_id"]
            start, end = item["start"], item["end"]
            if corpus[pid][start:end] != item["trigger"]:
                raise ValueError("Source span mismatch")
            key[pid].append(
                [
                    name.split("-")[1],
                    start,
                    end,
                    [digest(x) for x in item["corrections"]],
                ]
            )
    if sum(map(len, key.values())) != 300:
        raise ValueError("Expected 300 targets")
    compact = {k: sorted(v, key=lambda x: x[1]) for k, v in sorted(key.items())}
    KEY.write_text(
        json.dumps(compact, sort_keys=True).replace('], ["', '],\n["') + "\n"
    )


def split_runs(folder):
    export()
    expected = [r["id"] for r in read(JOINT)]
    trace = json.loads((folder / "trace.json").read_text())
    if trace["input_sha256"] != checksum(JOINT) or trace["n"] != len(expected):
        raise ValueError("Combined GPU/CPU export mismatch")
    for profile in ("web", "ensemble"):
        preds = load_predictions(folder / f"{profile}.jsonl")
        if list(preds) != expected:
            raise ValueError("Predictions for a different source")
        for group, keys in (("sahu", expected[:500]), ("deck", expected[500:])):
            (CACHE / f"{group}-{profile}.jsonl").write_text(
                "".join(
                    json.dumps({"id": k, "corrected": preds[k]}) + "\n" for k in keys
                )
            )
    (CACHE / "sahu-trace.json").write_text(json.dumps(trace, indent=2) + "\n")


def align(text, edits, targets, *, include_prefix=True):
    """Match spans, assigning prefix insertions to the following target."""
    assigned = defaultdict(list)
    extra = []
    for edit in edits:
        a, b = edit["start"], edit["end"]
        touched = [
            code
            for code, i, j, _ in targets
            if (a < j and i < b) or (include_prefix and i == a == b)
        ]
        if not touched:
            extra.append(edit)
        for code in touched:
            assigned[code].append(edit)
    findings = {}
    for code, i, j, answers in targets:
        changes = assigned.get(code)
        if not changes:
            continue
        left = min(i, changes[0]["start"])
        right = max(j, changes[-1]["end"])
        amended = apply(
            text[left:right],
            [dict(e, start=e["start"] - left, end=e["end"] - left) for e in changes],
        )
        findings[code] = (digest(amended) in answers, text[left:right], amended)
    return findings, extra


def collect(profile, *, include_prefix=True):
    raw = load_predictions(
        CACHE / f"deck-{'ensemble' if profile == 'ensemble' else 'web'}.jsonl"
    )
    keys = json.loads(KEY.read_text())
    checker = Inline() if profile == "editor" else None
    output = {}
    audit = []
    for pid, text in paragraphs().items():
        group = pid.rsplit("-", 1)[0]
        record = output.setdefault(group, {"accepted": [], "other": [], "extra": 0})
        edits = []
        for offset, s in _sentences(text):
            y = raw.pop(f"{pid}-{offset}")
            span_edits = checker.suggestions(s, y) if checker else difference(s, y)
            for e in span_edits:
                edits.append(dict(e, start=offset + e["start"], end=offset + e["end"]))
        findings, extra = align(text, edits, keys[pid], include_prefix=include_prefix)
        for code, (ok, original, repl) in findings.items():
            record["accepted" if ok else "other"].append(code)
            audit.append(f"{pid} {code} {'Y' if ok else 'N'} [{original}] => [{repl}]")
        record["extra"] += len(extra)
        for e in extra:
            a, b = e["start"], e["end"]
            audit.append(
                f"{pid} extra {text[max(0, a - 18) : a]}[{text[a:b]} → {e['replacement']}]{text[b : b + 18]}"
            )
    if raw:
        raise ValueError("Extra predictions")
    (CACHE / f"deck-{profile}-review.txt").write_text("\n".join(audit) + "\n")
    return output


def metrics(data):
    cats = Counter()
    for block in data.values():
        hits = len(block["accepted"]) + len(block["other"])
        block["detected"] = hits
        block["missed"] = 50 - hits
        block["f05"] = round(
            5 * hits / (5 * hits + 4 * block["extra"] + block["missed"]), 6
        )
        cats.update(code[:2] for code in block["accepted"])
    return {
        "by_text": data,
        "hits": sum(b["detected"] for b in data.values()),
        "matched": sum(len(b["accepted"]) for b in data.values()),
        "extra": sum(b["extra"] for b in data.values()),
        "mean_f05": round(sum(b["f05"] for b in data.values()) / len(data), 6),
        "by_category": {c: cats[c] for c in ("PR", "CO", "CW", "GR", "RE")},
    }


def evaluate():
    strict = {name: metrics(collect(name, include_prefix=False)) for name in PROFILES}
    stats = {profile: metrics(collect(profile)) for profile in PROFILES}
    report = {
        "input_sha256": checksum(INPUT),
        "key_sha256": checksum(KEY),
        "n": 300,
        "exclude_prefix_insertions": {
            name: {k: s[k] for k in ("hits", "matched", "extra", "mean_f05")}
            for name, s in strict.items()
        },
        "systems": stats,
    }
    (RESULTS / "deckert.json").write_text(json.dumps(report, indent=2) + "\n")
    for k, row in stats.items():
        print(k, {n: v for n, v in row.items() if n != "by_text"})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("task", choices=["export", "split", "score"])
    cli.add_argument("--folder", type=Path, default=Path("output"))
    args = cli.parse_args()
    if args.task == "export":
        export()
    elif args.task == "split":
        split_runs(args.folder)
    else:
        evaluate()
