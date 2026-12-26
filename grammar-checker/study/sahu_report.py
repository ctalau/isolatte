"""Generate product comparisons from aggregate counts with no text or product API calls."""

from pathlib import Path

from study.tables import get, sahu_scores, table

LABELS = {
    "Grammarly": "Grammarly",
    "Ginger": "Ginger",
    "LanguageTool": "LanguageTool",
    "ProWritingAid": "ProWritingAid",
    "After the Deadline": "After the Deadline",
    "editor": "Editor",
    "ensemble": "Ensemble",
    "web": "Web",
    "lt-dec": "LT Dec 25",
}


def p_value(n):
    return "<0.001" if n < 0.001 else f"{n:.3f}"


def render(result):
    systems = result["systems"]
    contrasts = []
    for c in result["comparisons"]:
        lo, hi = c["ci95_pp"]
        contrasts.append(
            [
                LABELS[c["first"]],
                LABELS[c["second"]],
                c["both"],
                c["first_only"],
                c["second_only"],
                f"{c['delta_pp']:+.1f} [{lo:+.1f}, {hi:+.1f}]",
                p_value(c["holm_p"]),
            ]
        )
    changes = []
    for name, v in systems.items():
        changes.append(
            [
                LABELS[name],
                v.get("changed", "—"),
                v["correct"],
                v.get("multi", "—"),
                v.get("all_correct", "—"),
                v.get("typography_correct", "—"),
                v["sensitivity_n498"],
                v["without_spelling"],
            ]
        )
    return f"""# A direct comparison on the Sahu et al. test

[Subham Sahu, Yogesh Kumar Vishwakarma, Jeevanlal Kori and Jitendra Singh Thakur (2020), *Evaluating performance of different grammar checking tools*](https://doi.org/10.30534/ijatcse/2020/201922020), *International Journal of Advanced Trends in Computer Science and Engineering*, 9(2), 2227–2233. See [Table 1](https://www.warse.org/IJATCSE/static/pdf/file/ijatcse201922020.pdf#page=2) for editions and [§3.4 and Figure 5](https://www.warse.org/IJATCSE/static/pdf/file/ijatcse201922020.pdf#page=5) for scoring and overall results.

## What was measured

We selected this study because the paper's [data site, reference 26](https://sites.google.com/view/idoresearch/home) and [pinned author repository](https://github.com/sub1120/grammar-error-correction/blob/17b2038453c06e66609d9cec3e4e4624e8bfbb66/Dataset/GTD.xlsx) supply the same workbook, including all inputs, accepted corrections and per-product YES/NO judgments. Direct comparisons with a different modern test set would confound the system with the questions asked.

The **2020** rows are the authors’ measurements of the free web versions of Grammarly, ProWritingAid, LanguageTool and After the Deadline, and the full Ginger API. We made no product requests. The **2026** rows are new runs of the previously frozen Editor, its Web model, the highest CoNLL-scoring Isolatte model Ensemble, and the open-source LanguageTool snapshot of 25 December run locally. We did not tune any of these systems on GTD. Product versions and editions matter. The two LanguageTool rows use different interfaces, vintages and scoring operators. Their gap cannot be attributed to an update alone.

Each column of errors contains 100 items. Total is the number of correct whole sentences out of 500 after **one suggestion**. Percent is 100 × total / 500.

{sahu_scores(systems)}

The last historical row counts 144 YES values. Cell K502 includes the column heading in its denominator, producing 144/501 = 28.74% as reported in the article. The common denominator gives **144/500 = 28.8%**. The first four totals reproduce the paper as published.

## Protocol and caveats

1. The authors collected textbook and online examples, inserted errors and had two English literature professors check them. We retain all 500 IDs and all 565 alternatives. Of these items, 49 allow multiple answers. Only opaque IDs and the source text reach inference. Every example is one request, including fragments.
2. We apply the first actionable suggestion once. Editor uses the first non-overlapping edit in reading order as shown by its UI. Web and Ensemble use the first contiguous word-level difference in their final proposed sentence. A single such difference may replace several words. Ensemble runs up to three model passes internally. For local LanguageTool we take its first replacement on the leftmost actionable match. No personal terms, retries after acceptance, or selection with access to references.
3. An actual change must match any reference after collapsing whitespace, with punctuation, case, and spelling preserved. A change to a word elsewhere can turn a good correction into a failed exact match. The article does not specify how it resolves every tie or every spacing variant. It provides only binary product outcomes, so it is impossible to apply a revised normalization to those outputs.
4. We also report the result of removing one duplicate and one invalid item. Rows 78 and 79 have identical normalized sources and keys. Item 469 already matches its only key and has five NO judgments. We retain these in the primary result so the denominator stays comparable. A literal slash can also occur in an answer. The [loader](sahu_data.py) preserves these cases.
5. The distribution is artificial. Many fragments need content that cannot be inferred. Some semantic keys prescribe a change of meaning based on what a textbook author considers plausible. Regional spelling preferences can also count as errors. No independent negative set exists, so these accuracies cannot answer how often the checker interrupts correct prose. Use [CWEB controls](PairedWeb.md) and [the intervention audit](EditorAudit.md) for that. Public examples may have appeared in model pretraining.

## Robustness checks

{table("System|Changed|First|Multi|Apply all|Typography|Cleaned / 498|Excl. spelling / 400", changes)}

*Changed* counts actual changes after one acceptance. *Multi* counts cases where applying every suggestion produced a different output from applying just the first. *Apply all* reuses the initial non-overlapping edits with no further request. *Typography* folds curly quotes and removes spaces before periods, commas, colons, semicolons, question marks and exclamation marks on both sides. *Cleaned* removes 79 and 469. *Excl. spelling* is the sum of the four remaining categories. These are exploratory checks. An em dash means the historical sentence outputs are unavailable. The primary metric remains *First*.

## Which rows did the tools get right?

[One row per question for all four new runs](results/sahu-outcomes.csv). The number following `sahu-` is the original item ID. A `match` is a successful repair, `other` is a changed sentence outside the key and `unchanged` means no edit was applied. To audit the pairs, join this file by ID to the product columns in the authors’ workbook.

{table("Our run|Historical tool|Both|Ours only|Theirs only|Difference in percentage points [95% CI]|Adjusted p", contrasts)}

We pair results by workbook ID. Each interval uses 20,000 percentile bootstrap draws resampling 499 distinct normalized sources with their duplicates kept together. Intervals describe sensitivity to the particular examples and are unadjusted. The exact two-sided test swaps system labels within source clusters under exchangeability. Holm adjustment covers the ten contrasts. Neither procedure addresses evaluation-year differences, template dependence, training exposure or the authors’ judgment calls.

## A second paper with missing sample IDs

[Wu et al. (2023), Table 2](https://arxiv.org/pdf/2303.13648#page=2) report F₀.₅ of **63.3 Grammarly**, **60.8 GECToR** and **53.1 ChatGPT** on 100 CoNLL-2014 sentences with alternative annotations. Section 3.1 describes sequential selection, while the limitations say random. No IDs are listed. Their protocol repeated Grammarly's Correctness suggestions until exhausted. We cannot pair our systems with those results.

As a sensitivity check, we located the two printed examples from Table 4 and page 5 in the alternate file, entries 18 and 45. If both belonged to one contiguous 100-sentence block, the first entry could be any of 1–18. We ran the pinned Python 3 MaxMatch port on all 18 overlapping blocks using our frozen CoNLL predictions. Editor obtained **57.14–58.76** and Ensemble **63.37–64.64**. These ranges are conditional on that assumption. They do not prove a win over Grammarly. A random noncontiguous sample need not fall within them. [All 18 windows](results/wu-sensitivity.json)

## Reproduction

Follow [setup and the GPU instructions](README.md) from the experiment root. Use the existing pinned taggers, Web gate and Hunspell dictionary. For the current open-source comparison, install the [LanguageTool snapshot](../baselines/README.md).

```sh
python -m study.sahu_data export
python -m study.sahu_score local
```

On an isolated CUDA worker, copy only the blind export as `inputs.jsonl` alongside the code, upstream modules and frozen gate. Run `python -m study.sahu_gpu`. Copy the three outputs back to the main machine as `.cache/sahu-web.jsonl`, `.cache/sahu-ensemble.jsonl` and `.cache/sahu-trace.json`. The last file contains timings across the full run and individual traces only for newly written examples. This standalone run uses 500 records. The [joint reproduction](README.md#commercial-study-replays) checks both papers in the original sequence of 608 requests and verifies the recorded input hash.

```sh
python -m study.sahu_score compose
python -m study.sahu_score score
python -m study.sahu_report
python -m study.wu_sensitivity
python -m study.tables
python -m study.publish
```

The optional Wu check requires the frozen full Editor and Ensemble predictions and the CoNLL archive. Skipping it preserves the original ranges. [Aggregate counts and tests](results/sahu.json) · [Measured GPU trace](results/sahu-trace.json). Run `python -m study.sahu_report` to rebuild this appendix from the committed counts alone.
"""


if __name__ == "__main__":
    Path("study/Sahu.md").write_text(render(get("sahu")))
