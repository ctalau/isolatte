"""Frozen spelling and proofreading comparisons, using only cached predictions."""

import json
import re
from collections import Counter

import numpy as np

from bench.outcomes import full_annotations
from checker import _sentences
from checker.edits import apply, select
from checker.inline import difference
from study.deckert import KEY, align, metrics, paragraphs
from study.deep_review import samples
from study.sahu_data import CACHE, download, examples
from study.sahu_score import RESULTS, first_and_all, hit, matched, read


def records(name):
    return {r["id"]: r for r in read(CACHE / (name + ".jsonl"))}


def combine(text, pred, spell, mode):
    edits = list(difference(text, pred))
    if mode == "base":
        return edits
    extra = spell["raw" if mode == "raw" else "ctx"]
    if mode == "hybrid":
        # Trust contextual candidates. Back off to simple lowercase dictionary fixes.
        extra = extra + [
            e
            for e in spell["raw"]
            if re.fullmatch("[a-z]{4,}", text[e["start"] : e["end"]])
            and e["replacement"].isalpha()
        ]
    return select(text, extra + edits)


def latency(values):
    return {
        "p50": round(float(np.median(values)), 2),
        "p95": round(float(np.percentile(values, 95)), 2),
    }


def run():
    source = samples()
    keys = examples(download())
    gold = json.loads(KEY.read_text())
    base = {
        k: r["corrected"]
        for f in ("study-ensemble", "deck-ensemble", "sahu-ensemble")
        for k, r in records(f).items()
    }
    calls = [records("deep-review"), records("deep-critic")]
    spell = records("spell")
    assert len(spell) == 7453
    assert all(set(c) == {r["id"] for r in source} for c in calls)
    full = {
        r["id"]: r["text"] for r in full_annotations() if r["refs"] == [r["text"]] * 2
    }
    assert len(full) == 4335
    from study.ctseg import counts, inputs, pairs

    ct = [p for p in pairs() if p.index == 0]
    ct_data = list(map(json.loads, inputs(ct).splitlines()))
    ct_spell = records("ct-spell")
    ct_calls = [records("ct-deep-review"), records("ct-deep-critic")]
    output = {}
    audit = {}
    for mode in ("base", "raw", "ctx", "hybrid", "flash", "critic"):
        deep = mode in ("flash", "critic")

        def edits(k, t, mode=mode, deep=deep):
            if deep:
                return list(difference(t, calls[int(mode == "critic")][k]["corrected"]))
            return combine(t, base[k], spell[k], mode)

        accepted = []
        changes = Counter()
        for row in keys:
            t = row["text"]
            first, all_edits = first_and_all(t, edits(row["id"], t))
            yes = hit(row, first)
            accepted.append(yes)
            changes[row["category"]] += int(yes)
            changes["all"] += int(hit(row, all_edits))
            changes["changed"] += int(first != t)
        if mode == "base":
            baseline = accepted
            assert sum(baseline) == 176
        result = {
            "sahu": sum(accepted),
            "categories": dict(changes),
            "vs_base": matched(keys, accepted, baseline),
            "vs_grammarly": matched(
                keys, accepted, [r["products"]["Grammarly"] for r in keys]
            ),
        }
        by = {}
        for pid, t in paragraphs().items():
            group = by.setdefault(
                pid.rsplit("-", 1)[0], {"accepted": [], "other": [], "extra": 0}
            )
            if deep:
                proposed = edits(pid, t)
            else:
                proposed = []
                for off, s in _sentences(t):
                    for e in edits(f"{pid}-{off}", s):
                        proposed.append(
                            dict(e, start=e["start"] + off, end=e["end"] + off)
                        )
            found, extra = align(t, proposed, gold[pid])
            for code, v in found.items():
                group["accepted" if v[0] else "other"].append(code)
            group["extra"] += len(extra)
        result["deckert"] = {k: v for k, v in metrics(by).items() if k != "by_text"}
        control_ids = [r["id"] for r in source[528:]]
        for label, ids in [("sample", control_ids)] + (
            [] if deep else [("full", list(full))]
        ):
            added = removed = changed = 0
            for k in ids:
                t = full[k]
                proposal = edits(k, t)
                new = apply(t, proposal)
                changed += int(new != t)
                original = apply(t, list(difference(t, base[k])))
                added += int(new != t == original)
                removed += int(new == t != original)
                if label == "sample":
                    for e in proposal:
                        a, b = e["start"], e["end"]
                        audit.setdefault((k, a, b, e["replacement"]), []).append(mode)
            result[label] = {"changed": changed, "added": added, "removed": removed}
        if deep:
            used = calls[: 1 + int(mode == "critic")]
            for label, rows in [
                ("sentence", source[:500]),
                ("paragraph", source[500:528]),
                ("control", source[528:]),
                ("total", source),
            ]:
                times = [sum(c[r["id"]]["ms"] for c in used) for r in rows]
                cost = sum(c[r["id"]]["usd"] for r in rows for c in used)
                result[label] = dict(
                    **latency(times),
                    usd=round(cost, 9),
                    per1000=round(cost * 1000 / len(rows), 6),
                    words=round(np.mean([len(r["text"].split()) for r in rows]), 1),
                )
        else:
            result["addon"] = (
                latency(
                    [r["hun_ms" if mode == "raw" else "ctx_ms"] for r in spell.values()]
                )
                if mode != "base"
                else None
            )
        preds = {}
        for r in ct_data:
            k, t = r["id"], r["text"]
            if deep:
                preds[k] = ct_calls[int(mode == "critic")][k]["corrected"]
            else:
                preds[k] = apply(t, combine(t, base[k], ct_spell[k], mode))
        result["ctseg"] = counts(ct, preds)
        output[mode] = result
    probe = records("probe-deep")
    assert len(probe) == 58
    output["live"] = {
        group: {
            metric: latency(
                [r[metric] for k, r in probe.items() if k.startswith(prefix)]
            )
            for metric in ("first_ms", "total_ms")
        }
        for group, prefix in [("paragraph", "t"), ("sentence", "cweb")]
    }
    output["usd"] = round(
        sum(r["usd"] for batch in calls + ct_calls + [probe] for r in batch.values()), 8
    )
    with (CACHE / "spell-audit").open("w") as f:
        for i, ((k, a, b, new), modes) in enumerate(sorted(audit.items())):
            t = full[k]
            print(
                i,
                ",".join(modes),
                t[max(0, a - 18) : a] + "[" + t[a:b] + "→" + new + "]" + t[b : b + 18],
                file=f,
            )
    (RESULTS / "spell-trial.json").write_text(json.dumps(output, indent=2) + "\n")


if __name__ == "__main__":
    run()
