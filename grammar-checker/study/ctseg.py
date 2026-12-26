"""Research-only CTSEG probe. Keep the corpus, blind inputs and predictions local."""

import argparse
import io
import json
import re
import subprocess
import sys
import tarfile
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from bench.data.fetch import CACHE, RAW, fetch, untokenize
from bench.m2 import CHECKSUMS, PORT, retokenize
from bench.run import load_predictions

VERSION = "c07705bf0c5934cb02b834cfdc78b62f3fd61739"
URL = f"https://codeload.github.com/SDS-NLP/CTSEG/tar.gz/{VERSION}"
DIGEST = "5648980c6f4ed5b895d199a6413bea3bcac752bf5e5d0b7cc5183744b6487d86"
INPUT = Path(".cache/ctseg-input.jsonl")


@dataclass(frozen=True)
class Pair:
    item: int
    level: str
    index: int
    source: str
    tokens: str
    refs: tuple[str, ...]
    annotations: dict

    def uid(self, side):
        key = f"{VERSION}-{self.item}-{self.index}-{side}"
        return "ctseg-" + sha256(key.encode()).hexdigest()[:16]


def parse_pair(block, item, level, index):
    line, *edits = block.splitlines()
    if not line.startswith("S "):
        raise ValueError("Missing source")
    tokens = line[2:]
    words = tokens.split()
    annotations = defaultdict(list)
    for edit in edits:
        span, kind, correction, _, _, ref = edit.split("|||")
        start, end = map(int, span.removeprefix("A ").split())
        if kind == "noop" or not 0 <= start <= end <= len(words):
            raise ValueError("Expected an in-bounds CTSEG edit")
        # Same annotation representation as the pinned M² scorer.
        annotations[int(ref)].append(
            (start, end, " ".join(words[start:end]), [correction])
        )
    if 0 not in annotations:
        raise ValueError("No reference 0")
    refs = []
    for ref in sorted(annotations):
        out, cursor = [], 0
        for start, end, _, (replacement,) in annotations[ref]:
            if start < cursor:
                raise ValueError("Overlapping edits within one CTSEG alternative")
            out.extend(words[cursor:start])
            out.extend(replacement.split())
            cursor = end
        refs.append(untokenize(" ".join(out + words[cursor:])))
    return Pair(
        item, level, index, untokenize(tokens), tokens, tuple(refs), dict(annotations)
    )


def archive_bytes(path):
    if path.exists():
        data = path.read_bytes()
    else:
        with urlopen(URL, timeout=60) as response:
            data = response.read()
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError(f"Checksum mismatch: {path}")
    if not path.exists():
        path.write_bytes(data)
    return data


def pairs():
    INPUT.parent.mkdir(exist_ok=True)
    data = archive_bytes(INPUT.parent / f"CTSEG-{VERSION}.tar.gz")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:

        def read(name):
            return archive.extractfile(f"CTSEG-{VERSION}/{name}").read().decode("utf-8")

        levels = {
            int(row[0]): row[-1]
            for row in (
                line.split("\t")
                for line in read("grammar_item_list.txt").splitlines()[1:]
            )
            if row[0]
        }
        if set(levels) != set(range(1, 264)):
            raise ValueError("Missing grammar items")
        for item, level in levels.items():
            blocks = read(f"m2/ID{item}.m2").strip().split("\n\n")
            if len(blocks) != 6 or level not in {"A1", "A2", "B1", "B2"}:
                raise ValueError(f"Unexpected CTSEG group for {item}")
            for index, block in enumerate(blocks):
                yield parse_pair(block, item, level, index)


def inputs(rows):
    blind = {}
    for pair in rows:
        blind[pair.uid("source")] = pair.source
        blind[pair.uid("control")] = pair.refs[0]
    if len(blind) != 2 * len(rows):
        raise ValueError("Duplicate CTSEG IDs")
    return "".join(
        json.dumps({"id": key, "text": blind[key]}) + "\n" for key in sorted(blind)
    )


def counts(rows, predictions):
    repaired = changed = control_changed = both = 0
    for pair in rows:
        pred = predictions[pair.uid("source")]
        clean = predictions[pair.uid("control")] == pair.refs[0]
        repaired += pred in pair.refs
        changed += pred != pair.source
        control_changed += not clean
        both += clean and pred in pair.refs
    return {
        "pairs": len(rows),
        "source_changed": changed,
        "exact": repaired,
        "control_changed": control_changed,
        "exact_and_control_preserved": both,
    }


def paired_results(rows, predictions):
    if set(predictions) != {p.uid(s) for p in rows for s in ("source", "control")}:
        raise ValueError("Expected predictions for exactly the blind CTSEG IDs")
    intact = [p for p in rows if not re.search(r"\w\?\w", p.source)]
    return {
        "all": counts(rows, predictions),
        "without_embedded_question_marks": counts(intact, predictions),
        "by_level": {
            k: counts([p for p in rows if p.level == k], predictions)
            for k in sorted({p.level for p in rows})
        },
    }


def macro_m2(rows, predictions):
    """Run MaxMatch separately per grammar item, then average the 263 scores."""
    groups = defaultdict(list)
    levels = {}
    for pair in rows:
        prediction = retokenize(
            pair.source, pair.tokens, predictions[pair.uid("source")]
        )
        groups[pair.item].append((prediction, pair.tokens, pair.annotations))
        levels[pair.item] = pair.level
    CACHE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as directory:
        for name in ("levenshtein.py", "util.py"):
            (Path(directory) / name).write_bytes(
                fetch(f"{RAW}/{PORT}/scripts/{name}", CHECKSUMS[name])
            )
        # Run the checksum-verified scorer outside the application's interpreter.
        code = """
import json, sys
from levenshtein import batch_multi_pre_rec_f1
results = {}
for group, rows in json.load(sys.stdin).items():
    predictions, original, annotations = zip(*rows)
    gold = [{int(k): [tuple(edit) for edit in edits] for k, edits in row.items()}
            for row in annotations]
    results[group] = batch_multi_pre_rec_f1(predictions, original, gold, beta=0.5)
print(json.dumps(results))
"""
        output = subprocess.check_output(
            [sys.executable, "-E", "-S", "-X", "utf8", "-c", code],
            cwd=directory,
            input=json.dumps(groups),
            text=True,
        )
    scores = json.loads(output)

    def summary(ids):
        selected = [scores[str(item)] for item in ids]
        p, r, f = (mean(column) for column in zip(*selected, strict=True))
        return {"items": len(selected), "precision": p, "recall": r, "f05": f}

    return {
        "scorer": PORT,
        "all": summary(groups),
        "by_level": {
            k: summary(item for item in groups if levels[item] == k)
            for k in sorted(set(levels.values()))
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("export")
    score = actions.add_parser("score")
    score.add_argument("engine")
    score.add_argument("--predictions", type=Path)
    args = parser.parse_args()
    rows = list(pairs())
    data = inputs(rows).encode("utf-8")
    if args.action == "export":
        INPUT.write_bytes(data)
        print(f"{2 * len(rows)} blind inputs at {INPUT}")
        return
    if not re.fullmatch(r"[a-z0-9_-]+", args.engine):
        parser.error("Use a short lowercase engine name")
    path = args.predictions or INPUT.parent / f"ctseg-{args.engine}.jsonl"
    pred = load_predictions(path)
    report = {
        "engine": args.engine,
        "revision": VERSION,
        "inputs_sha256": sha256(data).hexdigest(),
        "predictions_sha256": sha256(path.read_bytes()).hexdigest(),
        "paired": paired_results(rows, pred),
        "macro_m2": macro_m2(rows, pred),
    }
    out = Path(f"results/ctseg-{args.engine}.json")
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(out, report["paired"]["all"], report["macro_m2"]["all"])


if __name__ == "__main__":
    main()
