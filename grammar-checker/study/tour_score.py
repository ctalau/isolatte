"""Recompute the precision and recall experiment from archived responses."""

import sys
from collections import Counter

from bench.run import changes
from checker.edits import apply, select
from checker.inline import difference
from study.tournament import data, split


def pr(tp, n, total):
    p = tp / n if n else 0
    r = tp / total if total else 0
    return {
        "correct": tp,
        "attempts": n,
        "targets": total,
        "p": round(100 * p, 2),
        "r": round(100 * r, 2),
        "f1": round(200 * p * r / (p + r), 2) if tp else 0,
        "f05": round(500 * p * r / (p + 4 * r), 2) if tp else 0,
    }


def mixed(rows, output):
    tp = n = gold = touch = clean = 0
    for k, t, refs in rows:
        y = output[k]
        guess = changes(t, y)
        options = [changes(t, ref) for ref in refs]
        key = options[0]
        tp += len(key & guess)
        gold += len(key)
        n += len(guess)
        if all(r == t for r in refs):
            clean += 1
            touch += int(y != t)
    return dict(**pr(tp, n, gold), clean=clean, touched=touch)


def vote(text, options, threshold):
    votes = Counter()
    for out in options:
        votes.update(
            (e["start"], e["end"], e["replacement"]) for e in difference(text, out)
        )
    edits = [
        {"start": a, "end": b, "replacement": s}
        for (a, b, s), v in votes.most_common()
        if v >= threshold
    ]
    return apply(text, select(text, edits))


def outputs(part, name):
    return {k: v["corrected"] for k, v in data(part, name).items()}


if __name__ == "__main__":
    rows = split("dev")
    for name in sys.argv[1:]:
        pred = outputs("dev", name)
        print(name, len(pred), mixed(rows, pred) if len(pred) == len(rows) else "")
