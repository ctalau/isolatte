"""Fit edit reliability and set a per-sentence interruption budget on held-out web text."""

import json
import math
from hashlib import sha256
from pathlib import Path

import numpy as np

from bench.data.fetch import CWEB, fetch
from bench.run import changes
from study.editor import Policy, decide, reconstruct, split

SAVE = Path("study/results/gate.json")
HASHES = {
    "source": "d579f2193a35d6d833936cd0920e5d3c1138ffb4e48ad12dae791b8a0c9c115f",
    "ann1": "63242d3eb62c784116dd5788f366417ae39c175c485fa13576bfd0099bccda89",
    "ann2": "e97922e7f0b62024d0b7cadc5744ea79f05e1d7646e983e837ea03891a6dd424",
}


def features(words, candidate):
    index, action, prob = candidate
    word = words[index - 1] if index else ""
    target = action.partition("_")[2]
    p = max(1e-6, min(1 - 1e-6, prob))
    x = math.log(p / (1 - p))
    return [
        1,
        x,
        max(x - 3, 0),
        max(x - 6, 0),
        action.startswith("$APPEND_"),
        action == "$DELETE",
        action.startswith("$TRANSFORM_VERB"),
        action.startswith("$TRANSFORM_AGREEMENT"),
        action.startswith("$TRANSFORM_CASE"),
        word in {",", ".", "!", "?", ":", ";"},
        target in {",", ".", "!", "?", ":", ";"},
        word.lower() in {"the", "a", "an"} or target in {"the", "a", "an"},
        word.lower() in {"is", "am", "has", "are", "have", "was", "were", "been"},
        word.istitle(),
        word.isupper(),
        index <= 1,
        index >= len(words) - 1,
        len(word) > 6,
        any(c.isdigit() for c in word),
        math.log1p(len(words)),
    ]


def train(matrix, labels):
    x = np.array(matrix, dtype=float)
    y = np.array(labels, dtype=float)
    beta = np.zeros(x.shape[1])
    ridge = 2 * np.eye(len(beta))
    ridge[0, 0] = 0
    for _ in range(25):
        fitted = 1 / (1 + np.exp(-np.clip(x @ beta, -40, 40)))
        hessian = x.T @ ((fitted * (1 - fitted))[:, None] * x) + ridge
        delta = np.linalg.solve(hessian, x.T @ (fitted - y) + ridge @ beta)
        beta -= delta
        if np.max(np.abs(delta)) < 1e-9:
            break
    return beta


def samples():
    data = [
        fetch(f"{CWEB}/CWEB-G.dev." + name, h).decode().splitlines()
        for name, h in HASHES.items()
    ]
    for source, *refs in zip(*data, strict=True):
        validation = int(sha256(source.encode()).hexdigest()[:8], 16) % 3 == 0
        if not validation or all(s == source for s in refs):
            yield source, refs, validation


def fit(predict, target=0.02, batch_size=1):
    rows = []
    inputs = list(samples())
    for start in range(0, len(inputs), batch_size):
        batch = inputs[start : start + batch_size]
        tokens = [split(x[0]) for x in batch]
        guesses = predict([["$START"] + w for w, _ in tokens])
        for (source, refs, validation), (words, spans), candidates in zip(
            batch, tokens, guesses, strict=True
        ):
            gold = [changes(source, ref) for ref in refs]
            probes = []
            for candidate in candidates:
                new = decide(words, [candidate], Policy(1, 0), set())
                edit = changes(source, reconstruct(source, words, spans, new))
                if edit:
                    probes.append(
                        (features(words, candidate), int(any(edit <= g for g in gold)))
                    )
            rows.append((validation, probes))
    x, y = zip(*(pair for v, probes in rows if not v for pair in probes))
    beta = train(x, y)
    maxima = sorted(
        (
            max((beta @ features for features, _ in probes), default=-math.inf)
            for v, probes in rows
            if v
        ),
        reverse=True,
    )
    threshold = maxima[math.floor(len(maxima) * target)]
    assert math.isfinite(threshold)
    output = {
        "coefficients": beta.tolist(),
        "threshold": float(threshold),
        "target": target,
        "n_train_sentences": sum(not v for v, _ in rows),
        "n_train_edits": len(y),
        "n_positive": sum(y),
        "n_clean_calibration": len(maxima),
        "calibration_above": sum(int(x > threshold) for x in maxima),
    }
    return output


def filter_edits(words, edits, gate):
    return [
        e
        for e in edits
        if np.dot(gate["coefficients"], features(words, e)) > gate["threshold"]
    ]


def calibrate():
    from study.desktop import Desktop

    output = fit(Desktop("live").predict)
    SAVE.parent.mkdir(exist_ok=True)
    SAVE.write_text(json.dumps(output, indent=2) + "\n")
    print(output)


if __name__ == "__main__":
    calibrate()
