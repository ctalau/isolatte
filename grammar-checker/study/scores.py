"""One scoring path across CPU and hosted outputs. No engine-specific tuning."""

import json
import sys
from hashlib import sha256
from pathlib import Path

from bench.m2 import score
from bench.outcomes import full_annotations, rate
from bench.run import load_predictions
from bench.standard import cweb, jfleg
from study.ctseg import macro_m2, paired_results, pairs
from study.inputs import read

RESULTS = Path("study/results")


def interventions(rows, predictions):
    clean = [x for x in rows if all(y == x["text"] for y in x["refs"])]
    dirty = [x for x in rows if x["text"] not in x["refs"]]
    return {
        "clean_changed": rate(
            sum(predictions[x["id"]] != x["text"] for x in clean), len(clean)
        ),
        "changed_on_error": rate(
            sum(predictions[x["id"]] != x["text"] for x in dirty), len(dirty)
        ),
        "exact_on_error": rate(
            sum(predictions[x["id"]] in x["refs"] for x in dirty), len(dirty)
        ),
    }


def evaluate(name):
    source = Path(".cache/study.jsonl")
    path = Path(".cache/study-" + name + ".jsonl")
    predictions = load_predictions(path)
    sources = read(source)
    if {r["id"] for r in sources} != predictions.keys() or len(predictions) != 12160:
        raise ValueError(f"{name} must return one result per input")
    report = {
        "engine": name,
        "n": len(predictions),
        "source_sha256": sha256(source.read_bytes()).hexdigest(),
        "predictions_sha256": sha256(path.read_bytes()).hexdigest(),
    }
    challenge = list(pairs())
    ct = {k: v for k, v in predictions.items() if k.startswith("ctseg-")}
    report["paired"] = paired_results(challenge, ct)
    report["macro_m2"] = macro_m2(challenge, ct)
    report["technical"] = interventions(read("bench/data/technical.jsonl"), predictions)
    report["web"] = interventions(full_annotations(), predictions)
    report["conll14"] = score(predictions)
    print(
        name,
        report["conll14"]["f05"],
        report["paired"]["all"],
        report["macro_m2"]["all"],
        flush=True,
    )
    report["jfleg"] = jfleg(predictions)
    report["cweb_full"] = cweb(predictions, full=True)
    print(name, report["jfleg"]["gleu"], report["cweb_full"]["correction"], flush=True)
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / (name + ".json")).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    for name in sys.argv[1:]:
        evaluate(name)
