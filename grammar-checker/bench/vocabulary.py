"""Measure learning only ChatGPT, slop and LLM on the frozen technical set."""

import ctypes
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from baselines.harper import Harper
from baselines.languagetool import LanguageTool
from baselines.office import Hunspell, HunspellLT
from bench.run import DATA
from checker import Checker
from checker.edits import apply, select

TERMS = ("ChatGPT", "slop", "LLM")
PATTERN = re.compile(r"\b(?:" + "|".join(map(re.escape, TERMS)) + r")\b")
MODELS = {
    "hunspell": Hunspell,
    "hunspell-lt": HunspellLT,
    "languagetool": LanguageTool,
    "harper": Harper,
    "desktop": Checker,
}


def teach(model):
    """Update the native dictionary on this instance only."""
    if isinstance(model, HunspellLT):
        # The hybrid's dictionary is Hunspell. Its LT spelling rule stays off.
        teach(model.spelling)
    elif isinstance(model, Hunspell):
        add = model.lib.Hunspell_add
        add.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        add.restype = ctypes.c_int
        for term in TERMS:
            if add(model.handle, term.encode("utf-8")) != 0:
                raise RuntimeError(f"Could not add {term} to Hunspell")
    elif isinstance(model, LanguageTool):
        from jpype import JClass

        (rule,) = (
            r
            for r in model.tool.getAllActiveRules()
            if str(r.getId()) == "MORFOLOGIK_RULE_EN_US"
        )
        rule.addIgnoreTokens(JClass("java.util.ArrayList")(list(TERMS)))
    elif isinstance(model, Harper):
        model.add_words(TERMS)
    elif isinstance(model, Checker):
        if model.dictionary is not None:
            raise ValueError("This diagnostic requires an in-memory dictionary")
        for term in TERMS:
            model.learn(term)
    else:
        raise TypeError(type(model))


def predict(model, rows):
    result = {}
    for row in rows:
        source = row["text"]
        result[row["id"]] = apply(source, select(source, model.check(source)))
    return result


def outcomes(rows, outputs):
    clean = [r for r in rows if r["text"] in r["refs"]]
    errors = [r for r in rows if r["text"] not in r["refs"]]
    return {
        "clean": len(clean),
        "clean_changed": sum(outputs[r["id"]] != r["text"] for r in clean),
        "errors": len(errors),
        "fixed_exactly": sum(outputs[r["id"]] in r["refs"] for r in errors),
    }


def compare(rows, before, after):
    target = [r for r in rows if PATTERN.search(r["text"])]

    def score(outputs):
        return {"all": outcomes(rows, outputs), "with_terms": outcomes(target, outputs)}

    return {
        "before": score(before),
        "after": score(after),
        "changed_without_terms": [
            r["id"]
            for r in rows
            if not PATTERN.search(r["text"]) and before[r["id"]] != after[r["id"]]
        ],
        "predictions": {
            r["id"]: {"before": before[r["id"]], "after": after[r["id"]]}
            for r in target
        },
    }


def main():
    path = DATA / "technical.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    counts = Counter(term for r in rows for term in PATTERN.findall(r["text"]))
    if (
        len(rows) != 100
        or len({r["id"] for r in rows}) != 100
        or set(counts) != set(TERMS)
    ):
        raise ValueError(
            "Expected 100 technical inputs containing all three vocabulary items"
        )
    report = {
        "data_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "vocabulary": TERMS,
        "occurrences": counts,
        "engines": {},
    }
    for name, create in MODELS.items():
        model = create()
        before = predict(model, rows)
        teach(model)
        after = predict(model, rows)
        comparison = compare(rows, before, after)
        report["engines"][name] = comparison
        print(name, comparison["before"], comparison["after"], flush=True)
        del model
    Path("results").mkdir(exist_ok=True)
    Path("results/vocabulary.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
