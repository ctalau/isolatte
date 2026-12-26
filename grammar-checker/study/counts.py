"""Count accepted, extra and missed CoNLL edits using the same scorer as paper outputs."""

import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from bench.m2 import CHECKSUMS, PORT, RAW, conll_data, fetch, hypotheses
from bench.run import load_predictions


def counts(predictions):
    with tarfile.open(fileobj=io.BytesIO(conll_data()), mode="r:gz") as archive:
        gold = (
            archive.extractfile("conll14st-test-data/noalt/official-2014.combined.m2")
            .read()
            .decode()
        )
    rows = gold.strip().split("\n\n")
    quiet = [i for i, row in enumerate(rows) if len(row.splitlines()) == 1]
    src = [row.splitlines()[0][2:] for row in rows]
    hyp = list(hypotheses(gold, predictions))
    if len(quiet) != 136 or len(src) != 1312:
        raise ValueError("Unexpected CoNLL references")
    with tempfile.TemporaryDirectory() as tmp:
        for name, digest in CHECKSUMS.items():
            Path(tmp, name).write_bytes(fetch(f"{RAW}/{PORT}/scripts/{name}", digest))
        Path(tmp, "gold").write_text(gold)
        Path(tmp, "hyp").write_text("\n".join(hyp) + "\n")
        log = subprocess.check_output(
            [
                sys.executable,
                "-E",
                "-S",
                "-X",
                "utf8",
                "m2scorer.py",
                "-v",
                "hyp",
                "gold",
            ],
            cwd=tmp,
            text=True,
        )
    hit, proposed, target = map(
        int,
        re.findall(r"^(?:CORRECT|PROPOSED|GOLD) EDITS +: (\d+)$", log, re.MULTILINE),
    )
    return {
        "matched": hit,
        "extra": proposed - hit,
        "missed": target - hit,
        "untouched_n": len(quiet),
        "changed": sum(src[i] != hyp[i] for i in quiet),
        "f05": round(5 * hit / (4 * proposed + target), 4),
    }


if __name__ == "__main__":
    from study.uncertainty import CONTROLS, MODELS

    path = Path("study/results/conll-counts.json")
    report = {}
    for name in (*CONTROLS, *(n for n in MODELS if n not in CONTROLS)):
        prefix = "" if name in CONTROLS else "study-"
        report[name] = counts(load_predictions(Path(f".cache/{prefix}{name}.jsonl")))
        print(name, report[name], flush=True)
    path.write_text(json.dumps(report, indent=2) + "\n")
