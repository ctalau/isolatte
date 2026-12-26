"""Run each local engine in a fresh process, or score an external JSONL file."""

import argparse
import difflib
import hashlib
import json
import re
from collections import Counter
from math import ceil
from pathlib import Path
from time import perf_counter

DATA = Path(__file__).parent / "data"
CORPORA = ["writer", "cweb", "conll14", "jfleg"]
TOKEN = re.compile(r"\w+(?:['’]\w+)*|[^\w\s]")


def cases(corpus):
    path = (DATA if corpus == "writer" else DATA / "cache") / f"{corpus}.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def changes(source, target):
    """Exact contiguous token edits. Independent of a checker's span conventions."""
    a, b = TOKEN.findall(source), TOKEN.findall(target)
    return {
        (i, j, tuple(b[k:stop]))
        for op, i, j, k, stop in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
        if op != "equal"
    }


def count(row, pred):
    source, refs = row["text"], row["refs"]
    edits = changes(source, pred)
    # Choose one entire annotation. Never mix incompatible edits across references.
    match, neg_gold = max(
        (len(edits & gold), -len(gold)) for gold in (changes(source, ref) for ref in refs)
    )
    c = Counter(
        n=1,
        tp=match,
        fp=len(edits) - match,
        fn=-neg_gold - match,
        exact=int(pred in refs),
        changed=int(source != pred),
    )
    if all(ref == source for ref in refs):
        c.update(clean=1, clean_changed=int(pred != source))
    elif source not in refs:
        c.update(errors=1, fixed=int(pred in refs), flagged=int(pred != source))
    else:
        c.update(mixed=1)
    return c


def ratio(a, b):
    return round(a / b, 5) if b else None


def summary(c):
    t, f, m = c["tp"], c["fp"], c["fn"]
    return dict(
        c,
        precision=ratio(t, t + f),
        recall=ratio(t, t + m),
        f05=ratio(5 * t, 5 * t + 4 * f + m),
        false_alarm=ratio(c["clean_changed"], c["clean"]),
        fixed_rate=ratio(c["fixed"], c["errors"]),
    )


def latency(times):
    ordered = sorted(times)
    return {f"p{p}_ms": round(ordered[ceil(len(times) * p / 100) - 1], 3) for p in (50, 95, 99)}


def engine(name):
    from checker.edits import apply, select

    if name == "noop":
        return lambda text: text
    if name == "kotoshu":
        from baselines.kotoshu import Kotoshu

        return Kotoshu().correct
    if name == "roberta":
        from baselines.roberta import Roberta

        return Roberta().correct
    if name in {"hunspell", "hunspell-lt", "lightproof"}:
        from baselines.office import engine as office_engine

        model = office_engine(name)
    elif name == "harper":
        from baselines.harper import Harper

        model = Harper()
    elif name in {"languagetool", "lt-dec"}:
        from baselines.languagetool import LanguageTool

        model = LanguageTool(snapshot=name == "lt-dec")
    elif name in {"pb", "og", "pb-fp32"}:
        from checker.tagger import Tagger

        model = Tagger(name.split("-")[0], fp32=name.endswith("fp32"))
    else:
        from checker import Checker

        model = Checker(mode=name)
    return lambda text: apply(text, select(text, model.check(text)))


def load_predictions(path):
    predictions = {}
    for line in path.read_text().splitlines():
        p = json.loads(line)
        if p["id"] in predictions or not isinstance(p["corrected"], str):
            raise ValueError(f"Bad or duplicate prediction {p['id']}")
        predictions[p["id"]] = p["corrected"]
    return predictions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", type=str)
    parser.add_argument("--corpus", nargs="+", choices=CORPORA, default=CORPORA)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--predictions", type=Path)
    group.add_argument("--export", type=Path, help="Save IDs + inputs for a blinded run")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9_-]+", args.name):
        parser.error("Use a short lowercase engine name")
    data = {key: cases(key) for key in args.corpus}
    rows = [r for ds in data.values() for r in ds]
    ids = {r["id"] for r in rows}
    if len(ids) != len(rows):
        raise ValueError("Duplicate benchmark ids")
    if args.export:
        args.export.write_text(
            "".join(json.dumps({"id": r["id"], "text": r["text"]}) + "\n" for r in rows)
        )
        return
    report = {"engine": args.name, "corpora": {}}
    predictions = {}
    if args.predictions:
        predictions = load_predictions(args.predictions)
        if predictions.keys() != ids:
            raise ValueError(f"Input and output IDs differ: {len(ids ^ predictions.keys())}")
    else:
        start = perf_counter()
        correct = engine(args.name)
        correct("The two models disagree about this example.")
        report["startup_and_first_ms"] = round(1000 * (perf_counter() - start), 2)
        for _ in range(10):
            correct("She have three good ideas.")
        Path(".cache").mkdir(exist_ok=True)
        with Path(f".cache/{args.name}.jsonl").open("w") as out:
            for corpus, samples in data.items():
                times = []
                for row in samples:
                    start = perf_counter()
                    pred = correct(row["text"])
                    times.append(1000 * (perf_counter() - start))
                    predictions[row["id"]] = pred
                    print(json.dumps({"id": row["id"], "corrected": pred}), file=out)
                report["corpora"][corpus] = latency(times)
                print(corpus, latency(times), flush=True)
    for corpus, samples in data.items():
        total = Counter()
        by_class = {}
        for row in samples:
            c = count(row, predictions[row["id"]])
            total.update(c)
            by_class.setdefault(row["category"], Counter()).update(c)
        scores = report["corpora"].setdefault(corpus, {})
        scores.update(summary(total))
        scores["data_sha256"] = hashlib.sha256(
            json.dumps(samples, sort_keys=True).encode()
        ).hexdigest()
        if len(by_class) > 1:
            scores["categories"] = {k: summary(v) for k, v in sorted(by_class.items())}
        print(corpus, summary(total))
    Path("results").mkdir(exist_ok=True)
    Path(f"results/{args.name}.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
