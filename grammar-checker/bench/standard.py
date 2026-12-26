"""Score saved checker outputs with the JFLEG GLEU scorer and CWEB ERRANT."""

import argparse
import ast
import difflib
import json
import re
import subprocess
import sys
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from bench.data.fetch import CACHE, CWEB, JFLEG, fetch

GLEU = JFLEG.rsplit("/", 1)[0] + "/eval/gleu.py"
GLEU_SHA = "b8bf3605b3c23a899734b406855dcfd8404ec7d8aa84cdfb25114439e5af9c29"
SOURCE_HASH = {
    "G": "48356b71e930dc5b6a87c669f522809aa5e34ecd3e974af743ca5cefd6c9652c",
    "S": "53fb7e7d458e67dc53defd3f3e0f0eafc09d3eb3b5542c5cdc2911ae9ee6fece",
}
M2_HASH = {
    "G": "0469935194e2220d0f9cc4f7d629aa2e5568585e8ba7d45ca2fb90018ff0314e",
    "S": "9e63a88b946c400199ef14c80eeb127b39650570c864ea9ac481c69259f763a0",
}


def rows(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        yield json.loads(line)


def predictions(path):
    result = {}
    for row in rows(path):
        key = row["id"]
        if key in result or not isinstance(row["corrected"], str):
            raise ValueError(f"Bad or duplicate prediction {key}")
        result[key] = row["corrected"]
    return result


def require_all(outputs, cases, prefix):
    actual = {k for k in outputs if k.startswith(prefix)}
    expected = {r["id"] for r in cases}
    if expected != actual:
        raise ValueError(f"{prefix} prediction IDs differ: {len(expected ^ actual)}")


def retokenize(source, tokenized, prediction, tokenize, *, ptb=False):
    """Preserve native source boundaries on unchanged chunks without using references."""
    tokens = iter(tokenized.split())
    groups = []
    original = source.split()
    for word in original:
        group = []
        chunk = ""
        while len(chunk) < len(word):
            tok = next(tokens, None)
            if tok is None:
                raise ValueError(f"Missing source tokens at {word!r}")
            group.append(tok)
            chunk += '"' if ptb and tok in {"''", "``"} else tok
        if chunk != word:
            raise ValueError(f"Cannot align tokenized source at {word!r}")
        groups.append(" ".join(group))
    if next(tokens, None) is not None:
        raise ValueError("Trailing tokens in source")
    target = prediction.split()
    out = []
    matcher = difflib.SequenceMatcher(None, original, target, autojunk=False)
    for op, i, j, a, b in matcher.get_opcodes():
        if op == "equal":
            out.extend(groups[i:j])
        elif a != b:
            out.extend(tokenize(" ".join(target[a:b])))
    return " ".join(out)


def jfleg(outputs):
    from nltk.tokenize import TreebankWordTokenizer

    cases = list(rows(CACHE / "jfleg.jsonl"))
    require_all(outputs, cases, "jfleg-")
    tokenize = TreebankWordTokenizer().tokenize
    source = CACHE / "test.src"
    refs = [CACHE / f"test.ref{i}" for i in range(4)]
    lines = [
        retokenize(r["text"], raw, outputs[r["id"]], tokenize, ptb=True)
        for r, raw in zip(cases, source.read_text(encoding="utf-8").splitlines(), strict=True)
    ]
    with TemporaryDirectory(dir=CACHE) as temp:
        script = Path(temp) / "gleu.py"
        script.write_bytes(fetch(GLEU, GLEU_SHA))
        system = Path(temp) / "system"
        system.write_text("".join(s + "\n" for s in lines), encoding="utf-8")
        # Use the upstream defaults. Its CLI parses an explicit --iter as a string.
        result = subprocess.check_output(
            [sys.executable, "-I", script, "-s", source, "-r", *refs, "--hyp", system],
            text=True,
        )
        mean, sd, _ = ast.literal_eval(result.splitlines()[-1])[0]
    return {"n": len(lines), "gleu": float(mean), "iteration_sd": float(sd), "iterations": 500}


@lru_cache(maxsize=1)
def annotator():
    import errant

    return errant.load("en")


@lru_cache(maxsize=16384)
def annotate(source, hypothesis):
    from errant.commands.parallel_to_m2 import noop_edit

    if source == hypothesis:
        return noop_edit()
    model = annotator()
    edits = model.annotate(model.parse(source), model.parse(hypothesis))
    return "\n".join(edit.to_m2(0) for edit in edits) or noop_edit()


def full_cweb():
    """Only sources and IDs. The 2,000 sampled rows keep their original IDs."""
    for split, expected in SOURCE_HASH.items():
        raw = fetch(f"{CWEB}/CWEB-{split}.test.source", expected)
        for i, text in enumerate(raw.decode().splitlines(), 1):
            yield {"id": f"cweb-{split.lower()}-{i:04d}", "text": text}


def cweb_pairs(outputs, cases):
    require_all(outputs, cases, "cweb-")
    gold = {}
    for split, expected in M2_HASH.items():
        url = CWEB.removesuffix("/raw") + f"/m2/CWEB-{split}.test.m2"
        blocks = fetch(url, expected).decode().strip().split("\n\n")
        for i, block in enumerate(blocks, 1):
            gold[f"cweb-{split.lower()}-{i:04d}"] = block

    def tokenize(text):
        return [t.text for t in annotator().nlp.make_doc(text)]

    for row in cases:
        key = row["id"]
        block = gold[key]
        line = block.split("\n", 1)[0]
        source = line.removeprefix("S ")
        hypothesis = retokenize(row["text"], source, outputs[key], tokenize)
        yield line + "\n" + annotate(source, hypothesis), block


def compare(pairs, *, detection=False, coder=None):
    """ERRANT 3.0.2 compare_m2 CLI operations on in-memory sentence blocks."""
    from errant.commands import compare_m2

    args = argparse.Namespace(
        dt=False,
        ds=detection,
        cse=False,
        filt=[],
        beta=0.5,
        single=False,
        multi=False,
        verbose=False,
    )
    counts = Counter()
    for i, (hyp, ref) in enumerate(pairs):
        original = hyp.split("\n", 1)[0]
        if original != ref.split("\n", 1)[0]:
            raise ValueError(f"ERRANT sources disagree at index {i}")
        proposed = compare_m2.process_edits(compare_m2.simplify_edits(hyp), args)
        reference = compare_m2.process_edits(compare_m2.simplify_edits(ref), args)
        if coder is not None:
            reference = {coder: reference[coder]}
        local, _ = compare_m2.evaluate_edits(proposed, reference, counts, i, original[2:], args)
        counts.update(local)
    tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
    p, r, f = compare_m2.computeFScore(tp, fp, fn, 0.5)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f05": f}


def consensus(pairs):
    """Recall of exact two-annotator agreements, independent of system labels."""
    from errant.commands.compare_m2 import simplify_edits

    gold, matched = Counter(), Counter()
    for hyp, ref in pairs:
        proposed = {(a, b, text) for a, b, _, text, _ in simplify_edits(hyp) if a >= 0}
        edits = [set(), set()]
        for a, b, label, text, coder in simplify_edits(ref):
            if a >= 0:
                edits[coder].add((a, b, text, label))
        for a, b, text, label in edits[0] & edits[1]:
            category = re.sub(r"^[RMU]:", "", label)
            gold[category] += 1
            if (a, b, text) in proposed:
                matched[category] += 1

    def summary(total, hits):
        return {"gold": total, "matched": hits, "recall": round(hits / total, 5) if total else None}

    result = summary(gold.total(), matched.total())
    result["categories"] = {key: summary(gold[key], matched[key]) for key in sorted(gold)}
    return result


def cweb(outputs, *, full=False):
    cases = list(full_cweb()) if full else sorted(rows(CACHE / "cweb.jsonl"), key=lambda r: r["id"])
    split = sum(r["id"].startswith("cweb-g-") for r in cases)
    pairs = list(cweb_pairs(outputs, cases))
    per_annotator = [compare(pairs, coder=i) for i in (0, 1)]
    return {
        "n": len(pairs),
        "correction": compare(pairs),
        "detection": compare(pairs, detection=True),
        "consensus": consensus(pairs),
        "individual": per_annotator,
        "mean_individual_f05": round(sum(x["f05"] for x in per_annotator) / 2, 5),
        "generic": compare(pairs[:split]),
        "sponsored": compare(pairs[split:]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engines", nargs="*")
    parser.add_argument(
        "--export-cweb-full", type=Path, help="Write all CWEB test sources without scoring"
    )
    parser.add_argument("--predictions", type=Path, help="Override file for a single engine")
    parser.add_argument(
        "--corpus", choices=["jfleg", "cweb", "cweb-full"], help="Default: JFLEG and sampled CWEB"
    )
    args = parser.parse_args()
    if args.export_cweb_full:
        if args.engines or args.predictions or args.corpus:
            parser.error("--export-cweb-full is a standalone operation")
        args.export_cweb_full.write_text(
            "".join(json.dumps(r) + "\n" for r in full_cweb()), encoding="utf-8"
        )
        return
    if not args.engines:
        parser.error("Provide one or more engine names")
    if args.predictions and len(args.engines) != 1:
        parser.error("--predictions requires a single engine name")
    Path("results").mkdir(exist_ok=True)
    for name in args.engines:
        if not re.fullmatch(r"[a-z0-9_-]+", name):
            parser.error("Use a short lowercase engine name")
        full = args.corpus == "cweb-full"
        filename = f"{name}-full" if full else name
        src = args.predictions or Path(f".cache/{filename}.jsonl")
        outputs = predictions(src)
        dest = Path(f"results/standard-{filename}.json")
        digest = sha256(src.read_bytes()).hexdigest()
        report = {"engine": name, "predictions_sha256": digest}
        if args.corpus and not full and dest.exists():
            report = json.loads(dest.read_text())
            if report["predictions_sha256"] != digest:
                raise ValueError(f"Rerun both scores for changed predictions: {name}")
        if args.corpus in {None, "jfleg"}:
            report["jfleg"] = jfleg(outputs)
            print(name, "GLEU", report["jfleg"]["gleu"], flush=True)
        if args.corpus != "jfleg":
            key = "cweb_full" if full else "cweb"
            report[key] = cweb(outputs, full=full)
            print(name, key, "ERRANT", report[key]["correction"], flush=True)
        dest.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
