"""Score a saved CoNLL-2014 run with the pinned Python 3 port of MaxMatch."""

import argparse
import difflib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from bench.data.fetch import CACHE, RAW, conll_data, fetch, untokenize
from bench.run import cases, load_predictions

PORT = "Katsumata420/m2scorer_python3/0c889bcdee1142a59d412771b3522d668f29d60a"
CHECKSUMS = {
    "m2scorer.py": "25dcadb6c062e9d1637d5be996f598528e01997795dd1fe9dfe60892e38492ad",
    "levenshtein.py": "8e00dc0ef2aff496da94bbab5ea91228a1eda9d5644b78616a6931753111f342",
    "util.py": "92eebaa479503ef54af98ee1af0d97dde12f1549609d3b874f5b586e74c37b08",
}


def tokenize_edit(text):
    """Approximate CoNLL's Treebank conventions for changed chunks only."""
    text = re.sub(r'([()"%])', r" \1 ", text)
    text = re.sub(r"([.,?!:;])(?=[.,?!:;]*(?:\s|$))", r" \1", text)
    text = re.sub(r"(?<=\w)(n't|'(?:s|ll|re|d|ve|m)?)(?=\s|$)", r" \1", text)
    return " ".join(text.split())


def retokenize(source, tokenized, prediction):
    """Preserve the original boundaries wherever the input words survived."""
    words = source.split()
    original = iter(tokenized.split())
    groups = []
    for word in words:
        group = next(original)
        while len(group.replace(" ", "")) < len(word):
            group += " " + next(original)
        if group.replace(" ", "") != word:
            raise ValueError(f"Unable to recover source boundaries for {word!r}")
        groups.append(group)
    if next(original, None) is not None:
        raise ValueError("Source has unaligned tokens")

    target = prediction.split()
    pieces = [tokenize_edit(word) for word in target]
    for i, j, n in difflib.SequenceMatcher(
        None, words, target, autojunk=False
    ).get_matching_blocks():
        pieces[j : j + n] = groups[i : i + n]
    return " ".join(pieces)


def hypotheses(gold, predictions):
    rows = cases("conll14")
    ids = {key for key in predictions if key.startswith("conll14-")}
    if ids != {r["id"] for r in rows}:
        raise ValueError("Expected predictions for exactly the CoNLL-2014 test IDs")
    tokens = [line[2:] for line in gold.splitlines() if line.startswith("S ")]
    for row, tokenized in zip(rows, tokens, strict=True):
        if row["text"] != untokenize(tokenized):
            raise ValueError(f"Source mismatch at {row['id']}")
        yield retokenize(row["text"], tokenized, predictions[row["id"]])


def score(predictions):
    with tarfile.open(fileobj=io.BytesIO(conll_data()), mode="r:gz") as archive:
        gold = (
            archive.extractfile("conll14st-test-data/noalt/official-2014.combined.m2")
            .read()
            .decode()
        )
    lines = list(hypotheses(gold, predictions))
    with TemporaryDirectory(dir=CACHE) as directory:
        path = Path(directory)
        for name, checksum in CHECKSUMS.items():
            (path / name).write_bytes(fetch(f"{RAW}/{PORT}/scripts/{name}", checksum))
        (path / "gold.m2").write_text(gold, encoding="utf-8")
        (path / "system").write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        output = subprocess.check_output(
            [sys.executable, "-E", "-S", "-X", "utf8", "m2scorer.py", "system", "gold.m2"],
            cwd=path,
            text=True,
        )
    metrics = {k.strip(): float(v) for k, v in (line.split(":") for line in output.splitlines())}
    return {
        "n": len(lines),
        "precision": metrics["Precision"],
        "recall": metrics["Recall"],
        "f05": metrics["F_0.5"],
        "scorer": PORT,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--predictions", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9_-]+", args.name):
        parser.error("Use a short lowercase engine name")
    predictions = load_predictions(args.predictions or Path(f".cache/{args.name}.jsonl"))
    report = dict(engine=args.name, corpus="conll14", **score(predictions))
    Path("results").mkdir(exist_ok=True)
    Path(f"results/{args.name}-m2.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report)


if __name__ == "__main__":
    main()
