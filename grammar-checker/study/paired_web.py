"""Paired inference on exact CWEB agreements and changes per control word."""

import argparse
import json
import math
import unicodedata
from collections import Counter
from hashlib import sha256
from pathlib import Path

import numpy as np

from bench.outcomes import full_annotations
from bench.standard import cweb_pairs, predictions, require_all

ROOT = Path("study")
OUT = ROOT / "results/paired-web.json"
CONTROLS = {
    "lt-dec": "LanguageTool Dec 25",
    "lt-inline": "LT + safeguards",
    "lightproof": "LibreOffice 26.8",
    "hunspell-lt": "Hunspell + LT 6.8",
    "desktop": "Desktop v1",
}
NAMES = {"editor": "Editor", "web": "Web", **CONTROLS}
ENDPOINTS = ("repair_pct", "changes_per_1000_words")
SEED = 20261226
REPLICATES = 20_000


def agreed(block):
    """Include the error type in the agreement test, as in bench.standard.consensus."""
    from errant.commands.compare_m2 import simplify_edits

    edits = [set(), set()]
    for a, b, label, text, coder in simplify_edits(block):
        if a >= 0:
            edits[coder].add((a, b, text, label))
    return edits[0] & edits[1]


def measure(rows, targets, output):
    """Collect exact edit identities for a paired comparison."""
    require_all(output, rows, "cweb-")
    # Only sentences containing agreed edits need hypothesis alignments.
    active = [r for r in rows if targets[r["id"]]]
    requested = {r["id"]: output[r["id"]] for r in active}
    hits = {r["id"]: set() for r in rows}
    from errant.commands.compare_m2 import simplify_edits

    for r, (hyp, _) in zip(active, cweb_pairs(requested, active), strict=True):
        proposed = {(a, b, text) for a, b, _, text, _ in simplify_edits(hyp) if a >= 0}
        key = r["id"]
        hits[key] = {edit for edit in targets[key] if edit[:3] in proposed}
    return hits


def cluster(text):
    return " ".join(unicodedata.normalize("NFKC", text).split()).casefold()


def exact_p(delta):
    """Two-sided conditional randomization test by swapping systems per cluster."""
    values = [int(x) for x in delta if x]
    cutoff = abs(sum(values))
    if cutoff == 0:
        return 1.0
    # Count assignments by the sum of absolute weights given a minus sign.
    # A two-sided probability is twice the lower tail by symmetry.
    limit = (sum(map(abs, values)) - cutoff) // 2
    ways = {0: 1}
    for size, n in Counter(map(abs, values)).items():
        nxt = Counter()
        for k in range(min(n, limit // size) + 1):
            c = math.comb(n, k)
            for s, w in ways.items():
                if s + k * size <= limit:
                    nxt[s + k * size] += c * w
        ways = nxt
    return (2 * sum(ways.values())) / (1 << len(values))


def holm(pvalues):
    adjusted = [1.0] * len(pvalues)
    largest = 0.0
    for rank, i in enumerate(sorted(range(len(pvalues)), key=pvalues.__getitem__)):
        largest = max(largest, (len(pvalues) - rank) * pvalues[i])
        adjusted[i] = min(1.0, largest)
    return adjusted


def ratios(sums):
    """Column pairs are the two denominators, then the two counts for each system."""
    if np.any(sums[..., :2] == 0):
        raise ValueError("Undefined endpoint in a resample")
    return (
        sums[..., 2:].reshape(*sums.shape[:-1], -1, 2)
        * [100, 1000]
        / sums[..., None, :2]
    )


def resample(clusters, seed=SEED, replicates=REPLICATES):
    # Sampling the histogram is equivalent to drawing clusters with replacement.
    # Each replicate uses identical cluster multiplicities across all endpoints.
    bins, counts = np.unique(clusters, axis=0, return_counts=True)
    rng = np.random.Generator(np.random.PCG64(seed))
    points = ratios(clusters.sum(axis=0))
    samples = np.empty((replicates, *points.shape))
    for pos in range(0, replicates, 128):
        chunk = samples[pos : pos + 128]
        multiplicities = rng.multinomial(
            len(clusters), counts / len(clusters), size=len(chunk)
        )
        chunk[:] = ratios(multiplicities @ bins)
    return points, samples


def intervals(point, samples):
    ci = np.quantile(samples, (0.025, 0.975), axis=0, method="linear")
    return {
        label: {"value": round(float(point[j]), 5), "ci95": ci[:, j].round(5).tolist()}
        for j, label in enumerate(ENDPOINTS)
    }


def compare(rows, targets, outputs, contrasts, replicates=REPLICATES):
    keys = [r["id"] for r in rows]
    labels = list(outputs)
    groups = {}
    ix = [groups.setdefault(cluster(r["text"]), len(groups)) for r in rows]
    clean = {r["id"] for r in rows if r["refs"] == [r["text"]] * 2}
    words = [len(r["text"].split()) if r["id"] in clean else 0 for r in rows]
    data = np.zeros((len(groups), 2 + 2 * len(labels)), dtype=np.int64)
    np.add.at(data[:, 0], ix, [len(targets[k]) for k in keys])
    np.add.at(data[:, 1], ix, words)
    events = {}
    for i, (name, output) in enumerate(outputs.items()):
        matched = measure(rows, targets, output)
        changed = {
            r["id"] for r in rows if r["id"] in clean and output[r["id"]] != r["text"]
        }
        events[name] = ({(k, edit) for k in keys for edit in matched[k]}, changed)
        np.add.at(data[:, 2 + i * 2], ix, [len(matched[k]) for k in keys])
        np.add.at(data[:, 3 + i * 2], ix, [int(k in changed) for k in keys])
        print(name, "repairs and changed controls", *map(len, events[name]), flush=True)
    point, draws = resample(data, replicates=replicates)
    systems = {}
    for i, name in enumerate(labels):
        fixed, changed = map(len, events[name])
        systems[name] = {
            "matched": fixed,
            "changed": changed,
            **intervals(point[i], draws[:, i]),
        }
    comparisons, endpoints = [], []
    for a, b in contrasts:
        i, k = labels.index(a), labels.index(b)
        pair = intervals(point[i] - point[k], draws[:, i] - draws[:, k])
        for j, key in enumerate(ENDPOINTS):
            delta = data[:, 2 + i * 2 + j] - data[:, 2 + k * 2 + j]
            first, second = events[a][j], events[b][j]
            pair[key].update(
                p=exact_p(delta),
                first_only=len(first - second),
                second_only=len(second - first),
                both=len(first & second),
            )
            endpoints.append(pair[key])
        comparisons.append({"first": a, "second": b, **pair})
    for item, p in zip(endpoints, holm([item["p"] for item in endpoints]), strict=True):
        item["holm_p"] = p
    return {
        "sentences": len(rows),
        "clusters": len(groups),
        "agreed": int(data[:, 0].sum()),
        "controls": len(clean),
        "control_words": sum(words),
        "systems": systems,
        "comparisons": comparisons,
        "seed": SEED,
        "replicates": replicates,
        "numpy": np.__version__,
        "rng": "PCG64",
        "interval": "normalized source cluster bootstrap, paired percentile, unadjusted",
        "test": "exact two-sided cluster swap, Holm across all reported endpoint contrasts",
    }


def evaluate():
    rows = full_annotations()
    source = {r["id"]: r["text"] for r in rows}
    targets = {
        row["id"]: agreed(ref)
        for row, (_, ref) in zip(rows, cweb_pairs(source, rows), strict=True)
    }
    paths = {name: Path(f".cache/{name}-full.jsonl") for name in NAMES}
    paths["web"] = Path(".cache/study-web.jsonl")
    paths["lt-inline"] = Path(".cache/study-lt-inline.jsonl")
    if not paths["editor"].exists():
        del paths["editor"]
    contrasts = [("web", label) for label in CONTROLS]
    if "editor" in paths:
        contrasts = [("editor", name) for name in ("web", *CONTROLS)] + contrasts
    result = compare(
        rows, targets, {k: predictions(v) for k, v in paths.items()}, contrasts
    )
    result["predictions_sha256"] = {
        k: sha256(v.read_bytes()).hexdigest() for k, v in paths.items()
    }
    if (result["sentences"], result["agreed"], result["controls"]) != (6845, 803, 4335):
        raise ValueError("Unexpected CWEB coverage")
    return result


def interval(item, signed=False):
    first, second = item["ci95"]
    amount = f"{item['value']:+.2f}" if signed else f"{item['value']:.2f}"
    return f"{amount} [{first:.2f}, {second:.2f}]"


def pvalue(x):
    return "<0.001" if x < 0.001 else f"{x:.3f}"


def render(result):
    systems, pairs = result["systems"], result["comparisons"]
    total, clean, words = result["agreed"], result["controls"], result["control_words"]
    rows = [
        "# Paired comparisons on real websites",
        "",
        (
            f"Full CWEB test, {result['sentences']:,} sentences. All systems saw the same text. "
            "Editor and Web refer to the Isolatte research profiles. "
            "LT + safeguards is a post hoc comparison with the same Editor client over "
            "LanguageTool Dec 25 with its general spelling rule disabled. "
            f"**Repair** counts exact matches to {total:,} edits for which both annotators agreed "
            "on the span, replacement and category. The proposed category can differ. This is "
            "recall on a subset of edits. It omits extra changes and incomplete agreements. "
            "Use it alongside [overall ERRANT precision and recall](PAPER.md)."
        ),
        "",
        (
            f"**Interruption** counts any string change to one of the {clean:,} sentences both "
            f"annotators left intact, once per sentence. The denominator is {words:,} words "
            "in these controls, split on whitespace. The rate measures how often a writer might "
            "encounter a change. Some changes are helpful or optional. A checker may also flag "
            "text without offering a replacement. These data cannot establish the true false alarm rate."
        ),
        "",
        "| System | Repaired | Repair % [95% CI] | Changed controls | Changes per 1,000 control words [95% CI] |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, stats in systems.items():
        rows.append(
            f"| {NAMES[name]} | {stats['matched']} | {interval(stats[ENDPOINTS[0]])} | "
            f"{stats['changed']:,} | {interval(stats[ENDPOINTS[1]])} |"
        )
    rows += [
        "",
        "## Matched differences",
        "",
        (
            "Every difference is first system minus second. Positive repair differences and "
            "negative interruption differences favor the first. The two p columns are adjusted "
            "for all comparisons in this table. Brackets give unadjusted paired 95% intervals. "
            "A wide interval spanning zero leaves the direction uncertain. "
            "With few discordant cases the percentile interval can be misleadingly narrow. "
            "Use the adjusted exact test for evidence of a difference."
        ),
        "",
        "| First vs second | Repairs only by first / second | Repair difference, points | p | Difference per 1,000 control words | p |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for pair in pairs:
        repair, change = [pair[k] for k in ENDPOINTS]
        rows.append(
            f"| {NAMES[pair['first']]} vs {NAMES[pair['second']]} "
            f"| {repair['first_only']} / {repair['second_only']} "
            f"| {interval(repair, True)} | {pvalue(repair['holm_p'])} "
            f"| {interval(change, True)} | {pvalue(change['holm_p'])} |"
        )
    primary = next(iter(systems))
    lt = next(p for p in pairs if p["first"] == primary and p["second"] == "lt-dec")
    n = lt[ENDPOINTS[0]]
    if "editor" in systems:
        web = next(p for p in pairs if p["first"] == "editor" and p["second"] == "web")
        repair, change = [web[k] for k in ENDPOINTS]
        rows += [
            "",
            (
                "Editor and Web differed on just "
                f"{repair['first_only'] + repair['second_only']} agreed repairs and "
                f"{change['first_only'] + change['second_only']} control sentences. "
                f"The unadjusted exact p values were {pvalue(repair['p'])} and {pvalue(change['p'])}. "
                "This sample provides weak evidence for choosing between those profiles."
            ),
        ]
    rows += [
        "",
        (
            f"{NAMES[primary]} and LanguageTool shared {n['both']} exact repairs. "
            f"{NAMES[primary]} alone recovered {n['first_only']}, and LanguageTool alone recovered "
            f"{n['second_only']}. Together they missed {total - n['both'] - n['first_only'] - n['second_only']}. "
            "The union is a diagnostic upper bound for selection from these exact candidates. "
            "It assumes perfect selection and ignores conflicting or harmful edits."
        ),
        "",
        "## Inference and reproduction",
        "",
        (
            "The [authors shuffled the sentences before release](https://aclanthology.org/2020.emnlp-main.680.pdf#page=3). "
            "The release has no document IDs. Identical sources after NFKC, whitespace collapse "
            f"and case folding form {result['clusters']:,} clusters. Each of {result['replicates']:,} "
            "bootstrap draws samples this many clusters with replacement. All systems use the "
            "same draw and both denominators are recomputed. Intervals use the 2.5th and 97.5th "
            "percentiles. Dependence between distinct sentences from the same site could make them too narrow."
        ),
        "",
        (
            "For each endpoint the exact two-sided test swaps system labels within each independent "
            "cluster under exchangeability. It counts sign assignments whose absolute summed "
            "difference is at least the observed one. Denominators are shared and fixed in each swap. "
            f"Holm adjustment covers {2 * len(pairs)} tests. It cannot remove selection bias from inspecting "
            "earlier benchmark results. Treat the comparisons as exploratory."
        ),
        "",
        (
            "Prepare the [study predictions](README.md) and [full office controls](../bench/EXPERIMENTS.md) "
            "locally. From `grammar-checker/`, run "
            "`OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 .cache/scoring/bin/python -m study.paired_web`. "
            "The script reads `.cache/study-{web,lt-inline}.jsonl`, `.cache/{lt-dec,lightproof,hunspell-lt,desktop}-full.jsonl` "
            "and, when present, `.cache/editor-full.jsonl`. Obtain that file by keeping the original "
            "lines with IDs starting with `cweb-` from `.cache/study-editor.jsonl`. "
            "Without Editor it recomputes the smaller "
            "Web-only comparison family. Use `python -m study.paired_web --render-only` for "
            "this appendix from [aggregate data](results/paired-web.json)."
        ),
    ]
    return "\n".join(rows) + "\n"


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
    (ROOT / "PairedWeb.md").write_text(render(report))


if __name__ == "__main__":
    main()
