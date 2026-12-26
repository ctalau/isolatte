"""Blind a sample of changed web sentences for an exploratory qualitative audit."""

import argparse
import difflib
import hashlib
import json
from collections import Counter
from pathlib import Path

from bench.run import cases, load_predictions

ENGINES = ("desktop", "review", "languagetool", "hunspell-lt", "lightproof", "luna")
LABELS = {"repair", "optional", "harm", "unclear"}


def digest(*values):
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


def draw():
    chosen = {}
    for name in ENGINES:
        outputs = load_predictions(Path(f".cache/{name}.jsonl"))
        pool = [
            r
            for r in cases("cweb")
            if all(r["text"] == ref for ref in r["refs"]) and r["text"] != outputs[r["id"]]
        ]
        for row in sorted(pool, key=lambda r: digest("audit-1", r["id"]))[:20]:
            source = row["text"]
            proposed = outputs[row["id"]]
            key = digest(row["id"], source, proposed)
            chosen.setdefault(
                key, {"id": row["id"], "source": source, "proposal": proposed, "systems": []}
            )["systems"].append(name)
    return dict(sorted(chosen.items()))


def render(pair):
    old, new = pair["source"].split(" "), pair["proposal"].split(" ")
    spans = difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
    return " ".join(
        " ".join(old[i:j]) if tag == "equal" else f"[{' '.join(old[i:j])} → {' '.join(new[a:b])}]"
        for tag, i, j, a, b in spans
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--score", type=Path, help="Map SHA-256 item keys to labels")
    args = parser.parse_args()
    pairs = draw()
    if args.score:
        labels = json.loads(args.score.read_text())
        if labels.keys() != pairs.keys() or not set(labels.values()) <= LABELS:
            raise ValueError("Labels and sampled pairs differ")
        counts = {name: Counter() for name in ENGINES}
        for key, row in pairs.items():
            for system in row["systems"]:
                counts[system][labels[key]] += 1
        result = {"unique": len(pairs), "counts": counts}
        Path("results/audit.json").write_text(json.dumps(result, indent=2) + "\n")
        print(result)
    else:
        for i, (key, row) in enumerate(pairs.items(), 1):
            print(i, key, render(row))


if __name__ == "__main__":
    main()
