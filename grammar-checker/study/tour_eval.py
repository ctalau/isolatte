"""Frozen evaluation of proofreading policies on the two studies and web data."""

import hashlib
import json

import numpy as np

from bench.run import changes
from checker.inline import difference
from study.deckert import KEY, align, metrics, paragraphs
from study.sahu_data import download, examples
from study.sahu_score import RESULTS, first_and_all, hit, matched
from study.spell_trial import records
from study.tour_gate import MEMBERS, candidates, decode, review_output, scored
from study.tour_score import mixed, pr, vote
from study.tournament import data, long_form, split


def policies(part, rows):
    raw = {}
    gate = json.loads((RESULTS / "tour-gate.json").read_text())
    for name in [
        "baseline",
        "critic",
        "strict",
        "ds",
        "broad",
        "gemma",
        "muse",
        "judge",
        "final",
        "referee",
        "publish",
        "revise",
    ]:
        source = (
            records("deep-" + ("review" if name == "baseline" else name))
            if part == "test" and name in ("baseline", "critic")
            else data(part, name)
        )
        expected = {
            k for k, t, _ in rows if name not in ("publish", "revise") or long_form(t)
        }
        assert set(source) == expected, (part, name, len(source), len(expected))
        raw[name] = {k: r["corrected"] for k, r in source.items()}
    systems = {k: v for k, v in raw.items() if k not in ("publish", "revise")}
    for k, t, _ in rows:
        drafts = [raw[m][k] for m in MEMBERS]
        systems.setdefault("recall", {})[k] = review_output(t, drafts, gate, "recall")
        proposals = scored(t, candidates(t, drafts), gate["coeff"])
        for name, cut in gate["thresholds"].items():
            systems.setdefault(name, {})[k] = decode(t, proposals, cut)
        for n in (2, 3, 4, 5):
            systems.setdefault(f"vote{n}", {})[k] = vote(t, drafts[:5], n)
        for n in ("publish", "revise"):
            systems.setdefault(n, {})[k] = raw[n].get(k, systems["f1"][k])
    return systems


def score_test(out, rows, keys, marks):
    flags = []
    attempts = control = 0
    for row in keys:
        t = row["text"]
        edits = list(difference(t, out[row["id"]]))
        first, _ = first_and_all(t, edits)
        flags.append(hit(row, first))
        attempts += int(first != t)
    for k, t, _ in rows[528:]:
        control += int(bool(list(difference(t, out[k]))))
    by = {}
    for pid, t in paragraphs().items():
        group = by.setdefault(
            pid.rsplit("-", 1)[0], {"accepted": [], "other": [], "extra": 0}
        )
        found, other = align(t, list(difference(t, out[pid])), marks[pid])
        group["extra"] += len(other)
        for code, v in found.items():
            group["accepted" if v[0] else "other"].append(code)
    deck = metrics(by)
    n = deck["hits"] + deck["extra"]
    return {
        "sahu": pr(sum(flags), attempts, 500),
        "clean": control,
        "balanced": pr(sum(flags), attempts + control, 500),
        "historical": matched(keys, flags, [r["products"]["Grammarly"] for r in keys]),
        "deck": pr(deck["matched"], n, 300),
        "det": pr(deck["hits"], n, 300),
        "extra": deck["extra"],
        "categories": deck["by_category"],
        "mean_detection": deck["mean_f05"],
    }


def intervals(rows, systems):
    # Micro scores under paired sentence resampling.
    rng = np.random.default_rng(42)
    ix = rng.integers(len(rows), size=(5000, len(rows)))
    results = {}
    for name, out in systems.items():
        events = []
        for k, t, refs in rows:
            ref = changes(t, refs[0])
            guess = changes(t, out[k])
            events.append([len(ref & guess), len(guess), len(ref)])
        tp, n, g = np.array(events)[ix].sum(1).T
        results[name] = np.stack([tp / n, tp / g, 2 * tp / (n + g)], axis=1)
    return {
        name: np.round(
            100 * np.percentile(v - results["critic"], [2.5, 97.5], axis=0), 2
        ).tolist()
        for name, v in results.items()
    }


def main():
    report = {}
    dev = split("dev")
    report["dev"] = {
        name: mixed(dev, {k: r["corrected"] for k, r in data("dev", name).items()})
        for name in [
            "baseline",
            "critic",
            "strict",
            "ds",
            "broad",
            "gemma",
            "muse",
            "qwen",
            "judge",
            "final",
            "referee",
        ]
    }
    test = split("test")
    systems = policies("test", test)
    keys = examples(download())
    gold = json.loads(KEY.read_text())
    report["test"] = {
        name: score_test(out, test, keys, gold) for name, out in systems.items()
    }
    rows = split("web")
    web = policies("web", rows)
    report["web"] = {name: mixed(rows, out) for name, out in web.items()}
    report["ci"] = intervals(rows, web)
    confirm = split("confirm")
    validation = policies("confirm", confirm)
    report["confirm"] = {name: mixed(confirm, out) for name, out in validation.items()}
    report["confirm_ci"] = intervals(confirm, validation)
    for name, group in [("web", rows), ("confirm", confirm)]:
        other = [(k, t, refs[::-1]) for k, t, refs in group]
        report[name + "_second"] = {
            n: mixed(other, out)
            for n, out in (web if name == "web" else validation).items()
        }
    report["hashes"] = {
        part: hashlib.sha256(
            json.dumps([(k, t) for k, t, _ in items]).encode()
        ).hexdigest()
        for part, items in [
            ("dev", dev),
            ("web", rows),
            ("test", test),
            ("confirm", confirm),
        ]
    }
    from study.tournament import ROOT

    report["billing"] = {}
    for f in sorted(ROOT.glob("*.jsonl")):
        r = list(map(json.loads, f.read_text().splitlines()))
        report["billing"][f.stem] = {
            "n": len(r),
            "usd": round(sum(x["usd"] for x in r), 9),
        }
    (RESULTS / "tour.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
