"""OOF selection of an edit threshold, without lexical identities."""

import json
import re

import numpy as np

from study.calibration import train
from study.ctseg import pairs
from study.sahu_score import RESULTS
from study.tour_score import apply, changes, difference, mixed, outputs, select, split

MEMBERS = ["strict", "ds", "broad", "gemma", "muse", "final", "referee"]
THRESHOLDS = [
    0.15,
    0.2,
    0.25,
    0.3,
    0.35,
    0.4,
    0.45,
    0.5,
    0.55,
    0.6,
    0.65,
    0.7,
    0.75,
    0.8,
    0.85,
]


def candidates(t, drafts):
    votes = {}
    for i, y in enumerate(drafts):
        for e in difference(t, y):
            key = e["start"], e["end"], e["replacement"]
            votes.setdefault(key, set()).add(i)
    for (a, b, s), support in votes.items():
        w = t[a:b]
        pair = (w.strip().lower(), s.strip().lower())
        features = [
            1,
            *[int(n in support) for n in range(len(drafts))],
            len(support) == 1,
            len(support) == len(drafts),
            a == 0,
            b == len(t),
            not w.strip(),
            not s.strip(),
            w.lower() == s.lower(),
            not re.search("[a-zA-Z]", w + s),
            "," in w + s,
            any(z in {"a", "an", "the"} for z in pair),
            any(
                z in {"in", "on", "to", "at", "for", "of", "from", "by", "with"}
                for z in pair
            ),
            len((s + w).split()) > 2,
            any(x.isdigit() for x in s + w),
            len(t) > 120,
        ]
        yield {"start": a, "end": b, "replacement": s}, features


def scored(t, edits, coeff):
    return sorted(
        [(float(1 / (1 + np.exp(-np.dot(x, coeff)))), e) for e, x in edits],
        key=lambda p: -p[0],
    )


def decode(t, proposals, cut):
    return apply(t, select(t, [e for p, e in proposals if p >= cut]))


def review_output(t, drafts, gate, mode):
    from study.tour_score import vote
    from study.tournament import long_form

    if mode == "recall" and long_form(t):
        return vote(t, drafts, 3)
    cut = 0.15 if mode == "recall" else gate["thresholds"][mode]
    return decode(t, scored(t, candidates(t, drafts), gate["coeff"]), cut)


def fit():
    rows = split("dev")
    pred = [outputs("dev", name) for name in MEMBERS]
    fold = {
        p.uid(side): p.item % 5
        for p in pairs()
        for side in ["source", "control"]
        if p.index == 1
    }

    def group(k):
        return fold[k] if k in fold else int(k[1:]) % 5

    features = {k: list(candidates(t, [p[k] for p in pred])) for k, t, _ in rows}
    records = []
    for k, t, refs in rows:
        gold = changes(t, refs[0])
        for e, x in features[k]:
            edit = changes(t, apply(t, [e]))
            records.append((group(k), x, int(bool(edit) and edit <= gold)))

    def learn(f):
        x, y = zip(*[(x, y) for g, x, y in records if g != f])
        return train(x, y)

    fits = [learn(i) for i in range(5)]
    ranked = {k: scored(t, features[k], fits[group(k)]) for k, t, _ in rows}
    scores = {
        str(c): mixed(rows, {k: decode(t, ranked[k], c) for k, t, _ in rows})
        for c in THRESHOLDS
    }
    pick = {
        metric: float(max(scores, key=lambda c: scores[c][metric]))
        for metric in ("f1", "f05")
    }
    print(pick, scores[str(pick["f1"])], scores[str(pick["f05"])])
    return {
        "members": MEMBERS,
        "n": len(records),
        "thresholds": pick,
        "oof": scores,
        "coeff": learn(None).tolist(),
    }


if __name__ == "__main__":
    gate = fit()
    (RESULTS / "tour-gate.json").write_text(json.dumps(gate, indent=2) + "\n")
