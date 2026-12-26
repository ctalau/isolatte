"""Generate the standalone report from the two small aggregate files."""

from study.sahu_score import RESULTS
from study.tables import get, table

NAMES = {
    "baseline": "Flash v1",
    "critic": "Review v1",
    "ds": "Flash general",
    "strict": "Flash strict",
    "broad": "Flash broad",
    "gemma": "Gemma",
    "qwen": "Qwen4",
    "muse": "Glimmer",
    "judge": "Judge",
    "final": "Flash panel",
    "referee": "Glimmer panel",
    "vote2": "2 votes",
    "vote3": "3 votes",
    "vote4": "4 votes",
    "vote5": "5 votes",
    "f1": "Balanced",
    "f05": "Precise",
    "publish": "Publish",
    "revise": "Revise",
    "recall": "Coverage",
}


def tables(d):
    dev = []
    for name, label in NAMES.items():
        if name not in d["dev"]:
            continue
        row = d["dev"][name]
        dev.append([label, *[row[k] for k in ("p", "r", "f1", "f05", "touched")]])
    study = []
    web = []
    for name, label in NAMES.items():
        if name not in d["test"]:
            continue
        r = d["test"][name]
        study.append(
            [
                label,
                r["sahu"]["correct"],
                r["sahu"]["p"],
                r["clean"],
                r["deck"]["correct"],
                r["deck"]["p"],
                r["deck"]["r"],
                round(r["mean_detection"], 3),
            ]
        )
        w = d["web"][name]
        v = d["confirm"][name]
        web.append(
            [
                label,
                w["p"],
                w["r"],
                w["f1"],
                v["p"],
                v["r"],
                v["f1"],
                v["f05"],
                v["touched"],
            ]
        )
    return [
        table("System|P|R|F1|F₀.₅|Changed / 170", dev),
        table("System|S / 500|S P|Web / 500|D / 300|D P|D R|D det F₀.₅", study),
        table("System|A P|A R|A F1|B P|B R|B F1|B F₀.₅|B clean", web),
    ]


def render():
    d = get("tour")
    gate = get("tour-gate")
    dev, test, web = tables(d)
    return f"""# Precision and recall in English proofreading

Isolatte research · Experiment 2 · 26 December 2026 · API inference

## Question

Can a committee of inexpensive proofreaders catch more errors without recommending more unnecessary changes? We compare prompts, model families, adjudication, agreement voting and a trained edit filter. Latency was excluded from model selection. We retain negative controls and report false interventions even for our most accurate systems.

## Development experiment

We drew 80 sentences with at least one agreed edit and 100 controls from CWEB-G development data. Another 70 CTSEG grammar items contribute one erroneous and one corrected example each. This set contains 320 distinct texts. To keep the denominator fixed, we score exact token changes against the first reference throughout. Precision is the share of proposed changes that match. Recall is the share of reference changes recovered. A second valid wording can count against both. A touched control counts once, regardless of edit count.

*Table 1 · dev · Development scores in percent and corrected controls changed*

{dev}

Flash v1 and Review v1 reproduce the previous prompts. Flash general separates academic register from ordinary usage. The strict prompt makes defensible language a reason to abstain. Broad requests exhaustive proofreading. We also sent the general prompt to Gemma 4 31B IT, Qwen4 35B A3B and Muse Glimmer 1.5. Qwen uses three billion active parameters. We stopped it after development because it changed 100 of 170 controls. Glimmer required reasoning, so we used low effort. The other routes used disabled reasoning. All used temperature zero.

---

## 1. From complete drafts to local edits

### Which agreement counts?

We first request five separate drafts. Three use DeepSeek V4.1 Flash 1214 with different instructions. Gemma and Glimmer provide two more. Shared weights make the three Flash outputs correlated. We treat their agreement as a feature. We compare exact source offsets and replacement strings. Votes resolve overlapping proposals in descending order of support, keeping proposal order on ties.

Judge asks Flash to reconcile four drafts, excluding Glimmer. Flash panel and Glimmer panel use a more thorough instruction with all five drafts. All receive the original and deduplicated drafts, never answers or benchmark metadata. The previous Review v1 uses a Flash draft and dictionary hints.

### A fitted decision on each edit

The filter processes all five initial drafts plus both five-draft adjudications. It fits ridge logistic regression to {gate["n"]} candidates. Features encode which systems proposed an edit, consensus, punctuation, length, word classes and position. A positive label requires the edit’s entire token change to agree with the first reference. The model learns no word list or prompt examples.

Five-fold development predictions keep the two sides of each grammar item together. We tested thresholds from 0.15 to 0.85 in steps of 0.05. Balanced maximizes F1 at 0.20. Precise maximizes F₀.₅ at 0.50. We then refit once on development data. Their development F1 scores of 63.87 and 60.54 are estimates used for selection. [Coefficients and threshold sweep](results/tour-gate.json)

### Longer passages and a final iteration

Publish and Revise operate on inputs with at least 45 whitespace-delimited words and two sentence punctuation marks. Publish requests formal copyediting where appropriate. Revise lets Flash reconcile Publish, broad, general and Gemma drafts. Short inputs use Balanced. These variants test the value of more context and stronger editing instructions.

We introduced Coverage after seeing the aggregate paper and first web results. It uses 0.15 on short inputs and requires three of the seven drafts on longer inputs. This last change is exploratory on those sets. The second web draw was reserved for confirmation. None of the systems was trained on the two papers’ answer keys. Prior model exposure to public tests is unknown.

---

## 2. Two published comparisons

*Table 2 · replay · Sahu first suggestion, web interruptions and Deckert academic targets*

{test}

**S** counts whole sentences matching an accepted answer after the first visible change. S P divides by attempted changes on Sahu alone. The paper has no negative set. The web column separately counts visible changes on 500 unchanged CWEB controls. **D** counts exact repairs at marked spans. D precision divides repairs by the number of touched targets plus extra edits, and D recall divides by 300. A wrong attempt at the right location earns detection credit only. Detection F₀.₅ averages the six document scores.

[Sahu et al. (2020)](Sahu.md) reported 222/500 for Grammarly. Flash general reached 309 and Balanced 299. [Deckert (2026)](Deckert.md) credited DeepL Write with 76% suitable corrections including adequate deletions. The best exact result here is 225/300 (75%). The human and automated criteria differ. The high detection scores near the reported GPT-5 result of 0.91 do not establish superiority. Just three distinct academic texts underlie both spelling variants. None of these comparisons measures current commercial builds.

---

## 3. Transfer to web writing

*Table 3 · web · Exact edit percentages on disjoint draws A and B*

{web}

Each draw contains 250 sentences with an agreed correction and 250 controls. B clean counts controls changed on B. The two samples exclude the 500 earlier web controls, the development texts and duplicates. We used the first reference for scoring and both to select inputs. This deliberately enriched sample does not estimate precision at the lower error prevalence of a typical editor. The metric differs from the official ERRANT evaluation on full CWEB.

On A, Balanced raised precision from 45.05% for Review v1 to 61.26%, with recall of 62.96% versus 63.19%. The paired 95% bootstrap interval for the recall difference was −4.42 to +3.88 percentage points. The precision gain was clearer at +12.65 to +19.86 points. Precise trades recall for fewer interruptions. We therefore separate review and inline decisions.

---

## 4. Decision for the editor

**Use Balanced for a review action.** It had the highest exact-edit F1 on both web draws. Relative to the previous two-call DeepSeek system, it preserved roughly the same recall while flagging fewer accepted sentences. For passive underlining choose Precise. These modes reuse the same seven replies with different acceptance thresholds. No text is changed without the writer’s approval in the intended editor workflow. The new implementation is a research CLI, separate from the desktop app.

### Confirmation against the earlier checker

On draw B, Balanced increased precision by 19.63 points and recall by 0.22. The paired 95% intervals were +15.83 to +23.27 and −3.32 to +3.95. The improvement in F1 was 11.42 points, with an interval of +8.30 to +14.59. When scored against the other annotator, Balanced still achieved 57.45 F1 versus 43.40. These are pointwise intervals from 5,000 resamples. Model selection and multiple comparisons warrant caution.

Coverage improved both point estimates against Review v1 on A and B. On B its precision was 51.98% versus 39.26%, and recall was 58.31% versus 56.32%. The interval for that recall difference was −1.49 to +5.73. A gain in both metrics remains uncertain. Precise changed nine of 250 controls and recovered 38.80% of edits. An intervention can still be a valid alternative.

### When the objective changes

On the historical Sahu questions, the best count was 309 versus 222 for Grammarly. Those figures cannot establish superiority over a current product. On Deckert, requiring two votes recovered 225 answers, slightly ahead of 222 for Review v1. This aggressive policy also changed 100 of 250 accepted sentences on B. The high-precision policies missed many academic corrections. No single configuration leads both precision and recall.

### Expense and deployment

The 21,814 recorded new benchmark responses cost about USD 1.31 at observed OpenRouter rates, excluding setup probes and previously cached results. The seven calls for Balanced, Precise or Coverage cost about USD 0.56 per thousand web sentences averaged over A and B. The final CLI only requests the chosen policy. The experiment prioritized quality and used no additional rented GPU. Before shipping, evaluate reviewer acceptance on unseen editor sessions, including technical vocabulary, and verify privacy controls.

[All metrics and pointwise intervals](results/tour.json) · [Code and reproduction](Tournament-setup.md)
"""


if __name__ == "__main__":
    from study.publish import publish

    (RESULTS.parent / "Tournament.md").write_text(render())
    publish(
        "Tournament.md",
        "Tournament.pdf",
        "Precision and recall in English proofreading",
    )
