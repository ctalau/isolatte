"""Sensitivity to an unspecified CoNLL block. This is not a matched replication."""

import io
import json
import subprocess
import sys
import tarfile
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from bench.data.fetch import CACHE, RAW, conll_data, fetch
from bench.m2 import CHECKSUMS, PORT, hypotheses
from bench.run import load_predictions


def windows(blocks):
    # Table 4 and discussion on p. 5. Conditional on the sequential reading of §3.1.
    anchors = []
    for phrase in (
        "exercising is helpful for family potential disease",
        "constructs of the family and kinship are a social construct",
    ):
        found = [i for i, b in enumerate(blocks) if phrase in b.splitlines()[0]]
        if len(found) != 1:
            raise ValueError("Expected one matching source per printed example")
        anchors.append(found[0])
    return [
        s for s in range(len(blocks) - 99) if all(s <= i < s + 100 for i in anchors)
    ]


def score(path, lines, blocks):
    (path / "gold.m2").write_text("\n\n".join(blocks) + "\n\n")
    (path / "system").write_text("\n".join(lines) + "\n")
    output = subprocess.check_output(
        [sys.executable, "-E", "-S", "-X", "utf8", "m2scorer.py", "system", "gold.m2"],
        cwd=path,
        text=True,
    )
    return {
        name.strip(): float(value)
        for name, value in (line.split(":") for line in output.splitlines())
    }


def run():
    with tarfile.open(fileobj=io.BytesIO(conll_data()), mode="r:gz") as archive:
        gold = (
            archive.extractfile(
                "conll14st-test-data/alt/official-2014.combined-withalt.m2"
            )
            .read()
            .decode()
        )
    blocks = gold.strip().split("\n\n")
    starts = windows(blocks)
    report = {
        "scorer": PORT,
        "gold_sha256": sha256(gold.encode()).hexdigest(),
        "length": 100,
        "systems": {},
    }
    with TemporaryDirectory(dir=CACHE) as directory:
        path = Path(directory)
        for name, digest in CHECKSUMS.items():
            (path / name).write_bytes(fetch(f"{RAW}/{PORT}/scripts/{name}", digest))
        for name in ("editor", "ensemble"):
            src = Path(".cache/study-" + name + ".jsonl")
            aggregate = json.loads(Path(f"study/results/{name}.json").read_text())
            if sha256(src.read_bytes()).hexdigest() != aggregate["predictions_sha256"]:
                raise ValueError(f"{name} frozen predictions differ")
            lines = list(hypotheses(gold, load_predictions(src)))
            if len(blocks) != len(lines) or len(lines) != 1312:
                raise ValueError("Unexpected alternative test set")
            metrics = [
                {"first": s + 1, **score(path, lines[s : s + 100], blocks[s : s + 100])}
                for s in starts
            ]
            report["systems"][name] = metrics
            print(
                name,
                len(metrics),
                metrics[0],
                min(v["F_0.5"] for v in metrics),
                max(v["F_0.5"] for v in metrics),
                flush=True,
            )
    Path("study/results/wu-sensitivity.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )


if __name__ == "__main__":
    run()
