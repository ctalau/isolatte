"""Score blinded technical edits and paired controls. Publish only aggregate statistics."""

import argparse
import json
import math
from collections import Counter
from hashlib import sha256
from pathlib import Path

import numpy as np

from bench.run import load_predictions
from study import editor_data as corpus
from study.inputs import read

ROOT = Path("study")
OUT = ROOT / "results/editor-holdout.json"
DOC = ROOT / "EditorResults.md"
REFERENCE = "lt-dec"
NAMES = {
    "inline": "Editor",
    "heldout": "Web (GPU)",
    REFERENCE: "LanguageTool Dec 25",
    "lt-inline": "LT + safeguards",
    "hunspell-lt": "Hunspell + LT 6.8",
    "lightproof": "LibreOffice 26.8",
    "harper": "Harper 2.13",
    "desktop": "Desktop v1",
}
PAIR_METRICS = ("exact", "joint", "paired_changed", "mutated_changed")
SEED = 20261226
REPLICATES = 20_000
HASHES = {
    "blind": corpus.BLIND_SHA,
    "pairs": "4bb774f70a91fa84163a64c16d29570b0931b66bcc28f204d688a4c8a2a60d6a",
    "untouched": "2c0e61927bf4132c505b78c8f2b253aea1677237e7253ab2ebf56ddca49a17f7",
}


def source_page(row):
    page, sep, index = row["id"].partition("#")
    if not page or not sep or not index.isdigit():
        raise ValueError("Invalid source page identifier")
    return page


def inputs(cache):
    parts = {}
    for name, expected in HASHES.items():
        path = cache / f"editor-{name}.jsonl"
        if sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"{path} differs from frozen diagnostic")
        parts[name] = read(path)
    pairs, controls = parts["pairs"], parts["untouched"]
    blind = {r["id"]: r["text"] for r in parts["blind"]}
    ids = [r["source_id"] for r in pairs + controls] + [r["error_id"] for r in pairs]
    if (
        set(ids) != blind.keys()
        or len(set(ids)) != len(ids)
        or len(ids) != len(parts["blind"])
    ):
        raise ValueError("Input IDs must map one-to-one to all pairs and controls")
    if any(corpus.uid(v) != k for k, v in blind.items()):
        raise ValueError("Blind input ID does not match its content")
    for row in pairs:
        if (
            blind[row["source_id"]] != row["text"]
            or blind[row["error_id"]] != row["corrupted"]
        ):
            raise ValueError("Incorrect pair alignment")
    if {source_page(r) for r in pairs} & {source_page(r) for r in controls}:
        raise ValueError("Independent controls must use separate source pages")
    if (
        Counter(r["category"] for r in pairs)
        != {k: corpus.N_PAIRS for k in corpus.CATEGORIES}
        or len(controls) != corpus.N_UNTOUCHED
    ):
        raise ValueError("Unexpected category or control count")
    return blind, pairs, controls


def paired(r, output):
    repaired = output[r["error_id"]]
    fixed = repaired == r["text"]
    changed = output[r["source_id"]] != r["text"]
    return (fixed, fixed and not changed, changed, repaired != r["corrupted"])


def grouped_counts(entries, values):
    pages = {}
    ix = [pages.setdefault(source_page(r), len(pages)) for r in entries]
    totals = np.zeros((len(pages), *values.shape[1:]), dtype=np.int64)
    np.add.at(totals, ix, values)
    return totals


def bootstrap(rng, groups, n):
    """Resample pages, preserving source and system pairing and page sizes."""
    p = len(groups)
    draws = rng.multinomial(p, np.full(p, 1 / p), size=n)
    return (draws @ groups.reshape(p, -1)).reshape(n, *groups.shape[1:])


def delta(point, draws):
    low, high = np.quantile(draws, [0.025, 0.975], method="linear")
    return {
        "delta_pp": round(float(point), 5),
        "ci95_pp": [round(float(low), 5), round(float(high), 5)],
    }


def analyze(blind, pairs, controls, predictions, replicates=REPLICATES, seed=SEED):
    names = list(predictions)
    baseline = names.index(REFERENCE)
    for name, output in predictions.items():
        if output.keys() != blind.keys() or not all(
            isinstance(s, str) for s in output.values()
        ):
            raise ValueError(f"Incomplete or invalid {name} predictions")
    categories = list(dict.fromkeys(r["category"] for r in pairs))
    # One page can supply multiple categories. Keep per-category totals together.
    v = np.zeros(
        (len(pairs), len(categories), 1 + len(names) * len(PAIR_METRICS)),
        dtype=np.int64,
    )
    for i, r in enumerate(pairs):
        v[i, categories.index(r["category"])] = [
            1,
            *[x for pred in predictions.values() for x in paired(r, pred)],
        ]
    q = np.array(
        [
            [
                1,
                *[
                    pred[r["source_id"]] != blind[r["source_id"]]
                    for pred in predictions.values()
                ],
            ]
            for r in controls
        ],
        dtype=np.int64,
    )
    ppages = grouped_counts(pairs, v)
    qpages = grouped_counts(controls, q)
    rng = np.random.Generator(np.random.PCG64(seed))
    # Equal weight to the six categories, even when a sampled page is large.
    sums = bootstrap(rng, ppages, replicates)
    if np.any(sums[:, :, 0] == 0):
        raise ValueError("A bootstrap sample has an empty category")
    by_type = (
        100
        * sums[:, :, 1:].reshape(replicates, len(categories), len(names), -1)
        / sums[:, :, 0, None, None]
    )
    untouched = bootstrap(rng, qpages, replicates)
    fresh = 100 * untouched[:, 1:] / untouched[:, :1]
    across = by_type.mean(axis=1)
    totals = v.sum(axis=0)
    cases = totals[:, 0]
    scores = totals[:, 1:].reshape(len(categories), len(names), -1)
    rates = 100 * scores / cases[:, None, None]
    control_words = sum(len(blind[r["source_id"]].split()) for r in controls)
    result = {
        "n": len(blind),
        "pairs": len(pairs),
        "controls": len(controls),
        "pair_pages": len(ppages),
        "control_pages": len(qpages),
        "control_words": control_words,
        "pair_words": sum(len(r["text"].split()) for r in pairs),
        "categories": dict(zip(categories, cases.tolist(), strict=True)),
        "pages_per_category": {
            c: len({source_page(r) for r in pairs if r["category"] == c})
            for c in categories
        },
        "reference": REFERENCE,
        "systems": {},
        "interval": "paired percentile by HTML page within each disjoint pool, equal category weights, unadjusted",
        "seed": seed,
        "rng": "PCG64",
        "replicates": replicates,
        "numpy": np.__version__,
    }
    for i, name in enumerate(names):
        n = int(q[:, 1 + i].sum())
        stats = {
            **dict(zip(PAIR_METRICS, scores[:, i].sum(axis=0).tolist(), strict=True)),
            "untouched_changed": n,
            "untouched_per_1000_words": round(1000 * n / control_words, 5),
            "by_category": {
                k: dict(zip(PAIR_METRICS, scores[j, i].tolist(), strict=True))
                for j, k in enumerate(categories)
            },
        }
        refs = {"vs_lt": baseline}
        if name == "inline":
            for key, system in [
                ("vs_safeguards", "lt-inline"),
                ("vs_desktop", "desktop"),
            ]:
                if system in names:
                    refs[key] = names.index(system)
        for field, ref in refs.items():
            if i == ref:
                continue
            d = rates[:, i] - rates[:, ref]
            dd = by_type[:, :, i] - by_type[:, :, ref]
            stats[field] = {
                key: delta(d[:, m].mean(), across[:, i, m] - across[:, ref, m])
                for m, key in enumerate(PAIR_METRICS)
            }
            stats[field]["untouched_changed"] = delta(
                100 * (n - q[:, 1 + ref].sum()) / len(controls),
                fresh[:, i] - fresh[:, ref],
            )
            stats[field]["by_category"] = {
                k: {
                    key: delta(d[j, m], dd[:, j, m])
                    for m, key in enumerate(PAIR_METRICS)
                }
                for j, k in enumerate(categories)
            }
        result["systems"][name] = stats
    return result


def timings(name, stats, n):
    keys = ("p50_ms", "p95_ms", "p99_ms")
    if (
        stats["n"] != n
        or any(not math.isfinite(stats[k]) for k in keys)
        or not 0 <= stats["p50_ms"] <= stats["p95_ms"] <= stats["p99_ms"]
        or not 0 < stats["peak_rss_mib"] < math.inf
    ):
        raise ValueError(f"Invalid timings for {name}")
    fields = ("n", "peak_rss_mib", *keys)
    if name == "heldout":
        fields += ("gpu", "allocated_mib", "torch")
    return {k: stats[k] for k in fields}


def evaluate(cache=Path(".cache")):
    blind, pairs, controls = inputs(cache)
    paths = {name: cache / f"editor-{name}.jsonl" for name in NAMES}
    outputs = {k: load_predictions(p) for k, p in paths.items()}
    report = analyze(blind, pairs, controls, outputs)
    report["input_sha256"] = HASHES
    report["archive_sha256"] = corpus.SHA
    report["predictions_sha256"] = {
        k: sha256(p.read_bytes()).hexdigest() for k, p in paths.items()
    }
    for name in NAMES:
        if name != "inline":
            stats = json.loads(paths[name].with_suffix(".json").read_text())
            report["systems"][name]["timing"] = timings(name, stats, len(blind))
    return report


def interval(item):
    low, high = item["ci95_pp"]
    return f"{item['delta_pp']:+z.1f} [{low:.1f}, {high:.1f}]"


def table(headers, rows):
    return "\n".join(
        "| " + " | ".join(map(str, row)) + " |"
        for row in [headers, ["---"] + ["---:"] * (len(headers) - 1), *rows]
    )


def render(result):
    systems = result["systems"]
    labels = result["categories"]
    raw = systems["heldout"]["timing"]
    safe = systems["inline"]["vs_safeguards"]
    desktop = systems["inline"]["vs_desktop"]
    gains = {
        category: systems["inline"]["by_category"][category]["exact"]
        - systems["heldout"]["by_category"][category]["exact"]
        for category in labels
    }
    grammar_gain = sum(gains[k] for k in set(labels) - {"spelling", "repetition"})
    aggregate = table(
        [
            "System",
            "Mutated changed",
            "Exact",
            "Joint",
            "Originals changed",
            "Untouched changed",
            "Per 1,000 untouched words",
        ],
        [
            [
                NAMES[k],
                s["mutated_changed"],
                s["exact"],
                s["joint"],
                s["paired_changed"],
                s["untouched_changed"],
                f"{s['untouched_per_1000_words']:.2f}",
            ]
            for k, s in systems.items()
        ],
    )
    counts = table(
        ["System", *[c.capitalize() for c in labels]],
        [
            [
                NAMES[k],
                *[
                    " / ".join(
                        str(s["by_category"][c][key]) for key in PAIR_METRICS[:3]
                    )
                    for c in labels
                ],
            ]
            for k, s in systems.items()
        ],
    )
    comparison = table(
        ["System minus LT", "Exact", "Joint", "Originals changed", "Untouched changed"],
        [
            [
                NAMES[k],
                *[
                    interval(s["vs_lt"][key])
                    for key in (*PAIR_METRICS[:3], "untouched_changed")
                ],
            ]
            for k, s in systems.items()
            if k != REFERENCE
        ],
    )
    latency = []
    for k, s in systems.items():
        if "timing" not in s:
            continue
        t = s["timing"]
        latency.append(
            [
                NAMES[k],
                *[f"{t[key]:.2f}" for key in ("p50_ms", "p95_ms", "p99_ms")],
                "—" if k == "lightproof" else t["peak_rss_mib"],
                t.get("allocated_mib", "—"),
            ]
        )
    timing = table(
        [
            "System",
            "p50 ms",
            "p95 ms",
            "p99 ms",
            "Process peak RSS, MiB",
            "Peak torch allocation, MiB",
        ],
        latency,
    )
    return f"""# Editing Python library documentation

**A held-out technical diagnostic.** Starting from [Python {corpus.VERSION} HTML documentation]({corpus.URL}), we extracted short library paragraphs. We selected {result["pairs"]} originals from {result["pair_pages"]} HTML pages and created one mutation of each. We separately sampled {result["controls"]} unmodified controls from {result["control_pages"]} disjoint pages reserved by a hash of the filename. The [sampling procedure](EditorData.md) caps repeated source words and pages, masks code and emphasis for mutation and limits eligible originals to 9–32 whitespace-delimited words. Each engine saw the same {result["n"]:,} independent requests in opaque ID order without pair labels. No personalized dictionary was supplied.

Editor applies [Isolatte’s postprocessing](../checker/inline.py) to the same GPU Web outputs used below. Both Editor and LT + safeguards protect spans, check acronym agreement and repeated function words, and allow Hunspell to undo adjacent letter transpositions. LT + safeguards uses the 25 December 2026 LanguageTool snapshot with its `MORFOLOGIK_RULE_EN_US` dictionary rule disabled. We added this comparison **post hoc**, after seeing baseline results on the diagnostic. Each row is already one unit. This bypasses live sentence segmentation, per-keystroke state and Editor’s whole-sentence cache. Its spelling fallback can reuse a per-word cache. [Engine settings](../RESULTS.md#what-ran) distinguish LibreOffice’s own English services from the separate Hunspell and LanguageTool combination.

## Did the error disappear without disturbing the original?

**Exact** counts mutated inputs restored to the entire original string. **Joint** additionally requires preserving the corresponding unmodified input. The first four count columns each use {result["pairs"]} opportunities. A change to a mutated input can miss the intended error. Extra edits to another part of the sentence can invalidate an otherwise good repair. A [companion analysis](results/target-edits.json) also credits the target token edit when accompanied by other changes.

The last two columns measure interventions on the {result["controls"]} controls from separate pages ({result["control_words"]:,} words). A changed sentence counts once regardless of how many edits it contains. The paired originals contain {result["pair_words"]:,} words. We do not classify all changes to published text as mistakes.

{aggregate}

### Breakdown by mutation

Every cell shows **exact repairs / joint successes / originals changed**, each out of {corpus.N_PAIRS}. Smaller values are better in the third position. Untouched controls have no assigned mutation category.

{counts}

Compared with Web alone, Editor’s net change in exact recoveries was **{gains["spelling"]:+d}** for spelling, **{gains["repetition"]:+d}** for repetition and **{grammar_gain:d}** across the other four categories combined. The overall gain depends on the prevalence of each error in a user’s writing.

Agreement changes verb number. Modal and infinitive edits inflect a verb after a modal or *to*. Article edits interchange *a* and *an*. Spelling uses a finite list of common typos. Repetition duplicates a short word. Each category has the same sample size by design. These templates oversample local, reversible errors and omit most punctuation, word-choice and discourse errors. The test probes transfer to technical sentences. A published sentence can already be flawed and an automated mutation can be ambiguous. No independent panel adjudicated alternatives. Public documentation may have occurred in pretraining.

## Paired differences from LanguageTool’s December snapshot

Each value is a difference in percentage points with a 95% percentile interval. Higher is better for exact and joint success. Lower is better for the last two columns.

{comparison}

Against **LT + safeguards**, Editor’s differences in points were {interval(safe["exact"])} for exact recovery, {interval(safe["joint"])} for joint success, {interval(safe["paired_changed"])} for changed originals and {interval(safe["untouched_changed"])} for changed independent controls. Against **Desktop v1**, Editor’s differences were {interval(desktop["exact"])} for exact recovery, {interval(desktop["joint"])} for joint success, {interval(desktop["paired_changed"])} for changed originals and {interval(desktop["untouched_changed"])} for changed independent controls. Both comparisons are exploratory.

We resampled source pages with replacement {result["replicates"]:,} times, separately within the two disjoint pools. Every draw keeps both sides of each pair together and uses the same page counts across engines. For each draw we recompute rates per category and average the six rates equally. For the independent controls the denominator is the number of resampled controls. The intervals reflect page sampling under this design. They are unadjusted for multiple comparisons, cannot capture label uncertainty and can collapse at a ceiling. Category-level intervals and prediction digests are in the [aggregate report](results/editor-holdout.json).

## Warm requests and memory

{timing}

The [timing harness](editor_eval.py) warms up ten times and times one call per input, batch size one. Quantiles use nearest ranks. File I/O, network, startup and UI delay fall outside the timer. Two CPU runs could execute concurrently, so these one-pass measurements include possible contention. Peak RSS covers the calling process, including its loaded dependencies. We omit LibreOffice’s RSS because the process figure excludes the external office worker. Web ran on {raw["gpu"]} with PyTorch {raw["torch"]}. Its GPU figure covers peak allocated tensor memory. Driver and reserved memory can add overhead. Editor was composed offline. Its complete latency and memory were not measured on this set.

## Reproduce

From `grammar-checker/`, prepare the [local baselines](../bench/EXPERIMENTS.md) and [study environments](README.md). Generate the blind set locally and run the CPU checks in separate processes.

```sh
python -m study.editor_data export
for name in lt-dec lt-inline hunspell-lt lightproof harper desktop; do
    python -m study.editor_eval "$name"
done
```

On the CUDA worker, use the same code, dependencies and [frozen Web gate](results/web-gate.json). Supply only `.cache/editor-blind.jsonl` as `inputs.jsonl` and run `python -m study.editor_eval heldout`. Copy the resulting `output/heldout.jsonl` and `output/heldout.json` back as `.cache/editor-heldout.jsonl` and `.cache/editor-heldout.json`. Back in the main environment, compose Editor predictions and score all eight systems.

```sh
python -m study.compose --heldout
python -m study.editor_report
python -m study.target_edits
python -m pytest -q study/test_editor_report.py
```

Use `python -m study.editor_report --render-only` to rebuild this appendix from the checked-in aggregates. Keep all source text and individual predictions out of Git.
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--render-only", action="store_true")
    args = parser.parse_args()
    if args.render_only:
        report = json.loads(OUT.read_text())
    else:
        report = evaluate()
        OUT.parent.mkdir(exist_ok=True, parents=True)
        OUT.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    DOC.write_text(render(report))


if __name__ == "__main__":
    main()
