"""Generate the detailed appendix from the checked-in aggregates, with no paid calls."""

import json
from pathlib import Path

SYSTEMS = {
    "lightproof": "LibreOffice 26.8",
    "hunspell": "Hunspell 1.7.2",
    "hunspell-lt": "Hunspell + LT 6.8",
    "languagetool": "LanguageTool 6.8",
    "lt-dec": "LanguageTool Dec 25",
    "harper": "Harper 2.13",
    "mediapipe": "Google MediaPipe",
    "luna": "GPT-6 Luna",
    "desktop": "Isolatte Desktop",
    "review": "Isolatte Review",
    "research": "Isolatte Research",
    "roberta": "RoBERTa INT8",
    "pb": "Proofbird INT8",
    "og": "OGrammar INT8",
    "kotoshu": "Kotoshu CC",
    "coedit": "CoEdIT-large",
    "noop": "Leave unchanged",
}


def get(name):
    return json.loads(Path(f"results/{name}.json").read_text())


def score(value):
    return f"{100 * value:.2f}"


def prf(result):
    return [score(result[k]) for k in ("precision", "recall", "f05")]


def table(columns, values):
    def row(items):
        return "| " + " | ".join(str(x) for x in items) + " |"

    header = columns.split("|")
    if any(len(r) != len(header) for r in values):
        raise ValueError(f"Unmatched columns in {columns}")
    return "\n".join([row(header), row(["---"] + ["---:" for _ in header[1:]]), *map(row, values)])


def bound(rate):
    a, b = rate["wilson95"]
    return f"{score(a)}–{score(b)}"


def link(name, path):
    return f"[{SYSTEMS[name]}](results/{path}.json)"


def report():
    outcomes = get("outcomes")
    tech = get("technical")["engines"]
    primary = []
    web = []
    full = []
    technical = []
    classes = []
    full_classes = []
    timing = []
    para = []
    for name, label in SYSTEMS.items():
        main = get(name)["corpora"]
        m = get(name + "-m2")
        std = get("standard-" + name)
        c = std["cweb"]
        if (m["n"], std["jfleg"]["n"], c["n"]) != (1312, 747, 2000):
            raise ValueError(f"Wrong split in {name}")
        primary.append(
            [
                link(name, name + "-m2"),
                *prf(m),
                score(std["jfleg"]["gleu"]),
                score(c["correction"]["f05"]),
                score(c["detection"]["f05"]),
            ]
        )
        web.append(
            [
                link(name, "standard-" + name),
                *prf(c["correction"]),
                *prf(c["detection"]),
                c["consensus"]["matched"],
                main["cweb"]["clean_changed"],
            ]
        )
        by = c["consensus"]["categories"]
        keys = ["PUNCT", "ORTH", "SPELL", "DET", "PREP", "NOUN:NUM", "VERB:SVA"]
        classes.append([label, *[f"{by[k]['matched']}/{by[k]['gold']}" for k in keys]])
        if name in outcomes["cweb_full"]:
            fc = get(f"standard-{name}-full")["cweb_full"]
            r = outcomes["cweb_full"][name]
            by_full = fc["consensus"]["categories"]
            full_classes.append(
                [label, *[f"{by_full[k]['matched']}/{by_full[k]['gold']}" for k in keys]]
            )
            if fc["n"] != 6845 or r["n"] != 4335:
                raise ValueError(f"Incomplete full set for {name}")
            full.append(
                [
                    link(name, f"standard-{name}-full"),
                    *prf(fc["correction"]),
                    score(fc["mean_individual_f05"]),
                    score(fc["generic"]["f05"]),
                    score(fc["sponsored"]["f05"]),
                    score(fc["detection"]["f05"]),
                    fc["consensus"]["matched"],
                    r["count"],
                    score(r["rate"]),
                ]
            )
        w = main["writer"]
        wr = f"{w['fixed']} / {w['clean_changed']}"
        if name in tech:
            t = tech[name]
            paired = outcomes["technical"][name]
            technical.append(
                [
                    link(name, name),
                    wr,
                    t["fixed"],
                    bound(paired["exact"]),
                    paired["apostrophe_normalized"]["count"],
                    t["clean_changed"],
                    paired["both_fixed"],
                    paired["system_only"],
                    paired["lt_6_8_only"],
                ]
            )
        else:
            technical.append([link(name, name), wr, *(["–"] * 7)])
        if Path(f"results/paragraphs-{name}.json").exists():
            p = get(f"paragraphs-{name}")
            para.append(
                [
                    link(name, "paragraphs-" + name),
                    *prf(p["sentences"]),
                    *prf(p["paragraph"]),
                    p["different_outputs"],
                ]
            )
    for name, value in get("short-latency").items():
        timing.append(
            [
                SYSTEMS[name],
                *[f"{value[k]:.3f}" for k in ("load_and_first_ms", "p50_ms", "p95_ms", "p99_ms")],
                value["output_differences"],
            ]
        )
    names = {
        "jev": "TypeSafe Jev 1.16",
        "bekko": "Bekko v0 17M",
        "kev-0.8b": "Kev 1.0 0.8B",
        "kev-4b": "Kev 1.0 4B",
    }
    decision = [
        [
            names[engine],
            label,
            v["tp"],
            v["fn"],
            v["fp"],
            v["tn"],
            v["excluded"],
            score(v["balanced_accuracy"]),
            score(v["auroc"]),
        ]
        for engine, sets in outcomes["decisions"].items()
        for label, v in sets.items()
    ]
    interventions = [
        [
            SYSTEMS[k],
            v["technical"]["tp"],
            v["technical"]["fp"],
            score(v["technical"]["balanced_accuracy"]),
            v["cweb"]["tp"],
            v["cweb"]["fp"],
            score(v["cweb"]["balanced_accuracy"]),
        ]
        for k, v in outcomes["sentence_changes"].items()
    ]
    audit = [
        [SYSTEMS[k], *[values.get(c, 0) for c in ("repair", "optional", "harm", "unclear")]]
        for k, values in get("audit")["counts"].items()
    ]
    prices = []
    for label, v in get("luna-usage")["paired"].items():
        p = v["paragraph"]
        prices.append(
            [
                label.replace("_", " "),
                p["n"],
                v["words"]["mean"],
                p["tokens"]["prompt"],
                p["tokens"]["completion"],
                f"{p['mean_usd']:.9f}",
                f"{v['split_usd_per_paragraph']['mean']:.9f}",
                p["p50_ms"],
                p["p95_ms"],
            ]
        )
    sections = [
        "# Full English benchmark tables",
        "Generated by `python -m bench.tables` from the saved JSON summaries. See [engine identities and conclusions](RESULTS.md), [metrics](bench/SCORING.md) and [input sets](bench/data/README.md). The main metric tables link each system to its evidence. P means precision, R means recall. All P, R, F0.5 and GLEU values are points out of 100. A dash means no run. Empty predictions receive precision 100 by scorer convention.",
        "## Standard tests",
        "CoNLL-2014 uses M² on the full noalt test. JFLEG uses GLEU on the full test. CWEB here uses ERRANT on the same balanced sample of 2,000 website sentences for every system. Compare within each column. Detection credits an exact source span. Correction also requires the replacement.",
        table("Engine|CoNLL P|R|F0.5|JFLEG GLEU|CWEB correction F0.5|Detection F0.5", primary),
        "## Full CWEB test",
        "The 6,845 sentences include the sample. P, R and F0.5 use combined references. Mean F0.5 scores each annotator separately and averages the two scores, following the [main CWEB paper](https://aclanthology.org/2020.emnlp-main.680/). G and S are correction F0.5 on 3,981 generic and 2,864 sponsored website sentences. Consensus counts correct repairs of 803 edits both annotators specify identically. The last columns count any string change among 4,335 inputs both annotators left alone. [Change rates and intervals](results/outcomes.json)",
        table("Engine|P|R|F0.5|Mean F0.5|G|S|Detection F0.5|Consensus|Changed|Changed %", full),
        "### Agreed edits across all websites",
        "Exact repairs of agreed edits by error class. Both references must agree on span, category and replacement. These counts omit extra edits and only cover selected categories. The linked scores above include every category.",
        table(
            "Engine|Punctuation|Orthography|Spelling|Determiner|Preposition|Noun number|Verb agreement",
            full_classes,
        ),
        "## Common CWEB sample",
        "The first three scores measure correction, the next three measure detection. The last two columns count recovered edits out of 207 agreements and changes out of 1,249 unanimously unchanged sentences. Consensus recall is a diagnostic. It ignores other edits.",
        table("Engine|P|R|F0.5|Detect P|Detect R|Detect F0.5|Consensus|Changed", web),
        "### Which agreed edits were recovered",
        "Each cell shows exact repairs divided by the number of unanimously annotated edits in that category. Other categories are available in the linked JSON above. In particular, three agreement errors provide little evidence for a ranking.",
        table(
            "Engine|Punctuation|Orthography|Spelling|Determiner|Preposition|Noun number|Verb agreement",
            classes,
        ),
        "## Short original cases",
        "Writer shows exact repairs of 60 errors / changes to 60 controls. Technical has 50 errors and 50 controls. The 95% Wilson interval illustrates the uncertainty of the technical exact repair percentage under independent sampling. These authored cases have no probability sampling design. The apostrophe column also accepts a straight or curly apostrophe. The final three columns compare exact fixes to LanguageTool 6.8 on the same 50 errors. [Technical scores](results/technical.json) and [paired counts](results/outcomes.json)",
        table(
            "Engine|Writer|Exact|95% interval|Apostrophe|Changed|Both fixed|Engine only|LT only",
            technical,
        ),
        "## Qualitative review of changes",
        "Twenty sampled changed sentences per system. Counts describe only that conditional sample. A single AI reviewer saw 91 distinct pairs with the system labels hidden. See the [rubric and sampling caveats](bench/EXPERIMENTS.md) and [audit data](results/audit.json).",
        table("Engine|Repair|Optional|Harmful|Unclear", audit),
        "## Decision models",
        "We use the same binary question with each model. We count a yes probability of at least 0.5 as positive. Unanimously edited sentences count as positive, unanimously unchanged sentences as negative. Mixed sentences are excluded. Both balanced accuracy and area under the ROC curve are percentages. These are sentence decisions, with no proposed replacement. [Outcomes](results/outcomes.json)",
        table("Model|Set|TP|FN|FP|TN|Excluded|Balanced accuracy|AUROC", decision),
        "### Sentence changes by correction engines",
        "For comparison, count any string change as a positive decision. The columns count changes on technical errors (50), technical controls (50), CWEB unanimously edited sentences (279) and CWEB unanimously unchanged sentences (1,249). BA means balanced accuracy in percent. A change could address the wrong word. Issues without a proposed change are invisible to this measure.",
        table("Engine|Tech errors|Controls|Tech BA|Web edited|Unedited|Web BA", interventions),
        "## Paragraph context",
        "Each side scores the same 245 paragraphs with the local token-edit measure. The first uses joined sentence predictions and the second submits each complete paragraph. Different counts paragraphs whose two outputs differ. This is a separate context sensitivity test. Its raw scores have no M² interpretation.",
        table("Engine|Split P|R|F0.5|Whole P|R|F0.5|Different", para),
        "## GPT-6 Luna cost",
        "Words are whitespace-delimited. Prompt and output tokens are totals for whole-paragraph requests. Both cost columns give USD per paragraph, including the system instruction. Timings are serial HTTP round trips in ms. [Usage and percentiles](results/luna-usage.json)",
        table("Words|n|Mean words|Prompt|Output|Whole USD|Split USD|Median ms|p95 ms", prices),
        "## Local latency",
        "Milliseconds per complete technical sentence, one engine and request at a time on CPU. First includes Python adapter imports, setup and the first call in a fresh worker. The common local harness also loads the checker package for standalone engines. These timings depend on this harness. The 100 measured warm calls exclude UI and network. Differences count outputs differing from the earlier technical run. [Timing data](results/short-latency.json)",
        table("Engine|First|Median|p95|p99|Differences", timing),
    ]
    return "\n\n".join(sections) + "\n"


if __name__ == "__main__":
    Path("TABLES.md").write_text(report())
