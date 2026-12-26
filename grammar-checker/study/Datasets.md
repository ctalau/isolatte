# Dataset validity for interactive English proofreading

Appendix · 26 December 2026

**Our primary test for everyday writing is full CWEB.** It contains enough sentences left unchanged by both annotators to expose disruptive suggestions. CoNLL and BEA give stronger comparisons with published minimal-edit systems. CTSEG isolates syntax. JFLEG tests fluency. These answer different questions, so a weighted average would require a measured mix of user traffic and a cost for each kind of error.

## How much opportunity does a checker have to interrupt?

We counted exact string changes by the references in our [evaluation inputs](../bench/data/README.md). The columns are mutually exclusive. Two people may edit different mistakes in the same sentence. A sentence untouched by all reviewers is a useful negative **proxy**. It may still contain an error.

| Source set | Sentences | Median words | All leave alone | Mixed | All change |
|---|---:|---:|---:|---:|---:|
| CWEB full | 6,845 | 17 | 4,335 | 1,520 | 990 |
| CoNLL-2014 | 1,312 | 19 | 136 | 275 | 901 |
| JFLEG test | 747 | 15 | 32 | 150 | 565 |
| CTSEG original | 1,578 | 7 | 0 | 0 | 1,578 |
| Technical | 100 | 9 | 50 | 0 | 50 |
| Writer | 120 | 7 | 60 | 0 | 60 |

Words are whitespace-delimited. CTSEG supplies alternative repairs of deliberately incorrect inputs. Our paired controls are additional. The two authored sets have one reference apiece. Even zero interventions in 50 independent clean cases would leave a one-sided 95% binomial upper limit of 5.8%. These authored examples offer even less basis for population inference.

### What each result supports

| Evaluation | Best use | Threat to validity |
|---|---|---|
| [CWEB, Flachs et al. 2020, Tables 3–4 and Appendix B](https://aclanthology.org/2020.emnlp-main.680.pdf) | **High for intervention risk.** Distinguish generic websites (3,981) from sponsored copy (2,864). Report span detection and repair, reference agreement and the change rate on untouched text. | Both domains are published prose. Neither reproduces partial input or application-specific names. Preserve the paper's mean of individual annotator scores separately from combined-reference ERRANT. The common 2,000 rows are a stratified subset of the full test. |
| [CoNLL-2014, Ng et al., §§3–6](https://aclanthology.org/W14-1701.pdf) | **High for comparability.** Match M² on the two original annotations. | Fifty student essays on two prompts. A strong learner score gives little evidence about false alerts on polished prose. Alternative annotations, subsets and tokenization can change the ranking. Repeated paragraph runs reuse the essays. |
| [BEA-2019 W&I+LOCNESS, Bryant et al., Table 2](https://aclanthology.org/W19-4406.pdf) | **High for an external comparison.** 4,477 test sentences annotated five times, including 1,030 native English LOCNESS sentences. Prefer the blind ERRANT test and report proficiency bands. | The 4,384 development sentences have a different role. A development score cannot establish the test ranking. No blind submission here. |
| [CTSEG, Koyama et al. 2025, §§3–4](https://aclanthology.org/2025.acl-long.1026.pdf) | **High for diagnosis.** Six controlled examples for each of 263 grammar items, constructed by English teachers. | Single targeted errors, short sentences, no natural frequency weighting. Six examples per item offer weak evidence for any individual rule. |
| [JFLEG, Napoles et al. 2017](https://aclanthology.org/E17-2037.pdf) | **High for optional rewriting.** Four fluency-oriented rewrites per sentence, scored with GLEU. | Fluency edits include changes beyond grammar. The 32 unanimous negatives give weak evidence on interruption risk. |
| [Technical and Writer](../bench/data/README.md) | **High for regression tests.** Inspect names, repeated tokens, punctuation and acronyms case by case. | Balanced by design. Writer informed rules. Technical was held out in the original experiment and has since been inspected. Neither can certify out-of-sample performance of new variants. |

## Additional evidence and gaps

* **Context sensitivity.** On TEM-8, GECToR falls from 55.6 to 37.3 F₀.₅ with sentence-level context perturbations in [Wang et al. 2026, Table 2](https://aclanthology.org/2026.findings-acl.195.pdf). Keep perturbed results separate. In a desktop test, vary nearby product names while keeping the error and intended fix constant.
* **Domain transfer.** [Alhafni et al. 2026, Table 7](https://aclanthology.org/2026.lrec-1.137.pdf) score English essays at document level with ERRANT. GPT-5 outscored GPT-4o on ZAEBUC-W1 test (68.9 vs 66.8), with the order reversing on W2 (63.0 vs 65.9). These UAE student cohorts offer a useful additional learner population. For informal writing, [GMEG, Napoles et al. 2019](https://aclanthology.org/Q19-1032.pdf) adds Yahoo Answers alongside Wikipedia and FCE, with four professional corrections per sentence.
* **Specialist text.** [Taslimipoor et al. 2026, §3](https://aclanthology.org/2026.findings-emnlp.2165.pdf) annotate multiword expressions across 1,850 essays including BEA training and development texts. Use these for collocations and phrasal verbs, with explicit overlap checks. In scientific writing, [Xu et al. 2026, Table 5](https://aclanthology.org/2026.rocling-main.18.pdf) report 65.26 F₁ for SynBERT-base on AESW. This is a sentence-level decision about further editing. It gives no repair score or direct evidence about preserving identifiers in software documentation.

## CTSEG replication and paired controls

The [loader and scorer](ctseg.py) verify the [research-only release](https://github.com/SDS-NLP/CTSEG/tree/c07705bf0c5934cb02b834cfdc78b62f3fd61739) by SHA-256. Run from `grammar-checker/`. Keep corpus text, inputs and predictions local. The authors prohibit redistribution.

```sh
python -m study.ctseg export
# Process each .cache/ctseg-input.jsonl line independently.
# Save one {"id": "...", "corrected": "..."} record per input.
python -m study.ctseg score ENGINE --predictions .cache/ctseg-ENGINE.jsonl
python -m unittest study.test_ctseg
```

Replace `ENGINE` with a lowercase engine name. The export interleaves both sides in deterministic opaque-ID order. Only `id` and detokenized `text` are present. The checker receives text alone. The scorer reconstructs reference alternatives by applying edits separately for each annotation ID. Duplicate, missing and additional prediction IDs fail validation.

**Published-style analysis.** Score only the 1,578 original sources with the [pinned M² port](../bench/m2.py). Compute precision, recall and F₀.₅ within each grammar item, then average each statistic over the 263 items. A no-edit item has precision 1 by scorer convention. This can inflate macro precision for conservative systems. The following are the authors' Table 3 results, with no added controls.

| Published system | Macro precision | Macro recall | Macro F₀.₅ |
|---|---:|---:|---:|
| Transformer | 76.81 | 77.25 | 76.53 |
| GECToR | 79.83 | 57.83 | 71.66 |
| GPT-4-0613 | 83.47 | 85.29 | 83.64 |

Our prose input and recovery of token boundaries limit exact comparability. Every unmodified source recovers its original tokens. Feeding the first reference through that pipeline reproduces 1,577 of 1,578 token sequences and scores 99.84 macro F₀.₅. Tokenization and alignment of multi-edit corrections can lose credit even for a verbatim reference. Leaving all sources alone gives 0 F₀.₅. We checked the adapter against the scorer CLI on items 1, 41, 98, 173, 184 and 232 with a mix of unchanged and corrected predictions.

**Additional paired analysis.** Feed reference 0 as a second input per source (1,578 controls, 1,566 distinct strings). Count any change to the original, exact recovery of any full alternative, changes to the control, and joint success on both sides. A checker that rewrites one valid variant into another still interrupts the user. Three sources in items 144, 148 and 184 contain literal question marks inside words. Keep them for comparability and report sensitivity excluding those pairs in each JSON. This diagnostic estimates susceptibility to changing a nearby correct sentence. Its balanced design does not estimate everyday precision.

## Interpreting apparent false positives

An underline, a proposed replacement and a text change are three different observations. For checker output, score exact span detection separately from correct replacements. To measure a user's risk of interruption, audit raw underlines as well, including those without a fix. Report changed negative sentences per 100 and independently adjudicated incorrect suggestions per 1,000 words. Keep optional style changes separate from newly introduced mistakes and meaning changes.

Human evaluations at the edit and sentence levels can disagree. [Kobayashi et al. 2024, §§3 and 8.2](https://aclanthology.org/2024.tacl-1.47.pdf) demonstrate this with SEEDA, which reuses CoNLL sources. In a [2026 preprint, Labib et al., §4.3](https://arxiv.org/pdf/2605.07635), a hybrid evaluation judged 73.76% of 1,730 fine-tuned GPT-4o corrections differing from gold equally good or better. Humans resolved disagreements between two LLMs. The percentage applies only to that selected sample and judging protocol.

**Recommended confirmation experiment.** Reserve fresh, licensed documents by author and date before choosing thresholds. Cover documentation, issue reports, email and ordinary prose in measured traffic proportions. Have two reviewers label untouched text independently before exposing anonymized suggestions, with a third adjudicating disagreements. Preserve paragraph context. Report both the alert rate on agreed clean material and recall on agreed errors. Bootstrap by document, or by grammar item for CTSEG. Measure partial-word flicker, time to first stable suggestion and memory on an actual editing trace separately from completed-sentence quality.

## Overlap and leakage audit

We found zero exact source intersections across the six local sets above after Unicode NFKC, whitespace collapse and case folding. Full CWEB contained 6,797 distinct normalized inputs. We retain all released rows for benchmark comparability. This check covers source strings only. It cannot exclude near duplicates, shared authors or exposure during model training. The authors of CTSEG found roughly 60% of its **edits** in BEA training (§3.3). Common edit patterns alone do not demonstrate sentence leakage. Check model-specific training lists where available, including [NUCLE and W&I in CoEdIT](https://arxiv.org/pdf/2305.09857#page=13). Treat any score used to select a variant as exploratory.

The pinned [DistilBERT](https://huggingface.co/scianek/gec-distilbert-base-cased/blob/7031a43f3420c8fa306dffb443039d99e57bf4f5/README.md), [BERT](https://huggingface.co/scianek/gec-bert-base-cased/blob/dcf9f93322a315ea24036b1729be4fbffbb47950/README.md), [ELECTRA](https://huggingface.co/scianek/gec-electra-large/blob/bb4daaaea867b158686e7fce486fdba40c4ae2d8/README.md), [RoBERTa](https://huggingface.co/scianek/gec-roberta-large/blob/394b9cff4c5f5b6527f0e44cd1d9bd8df31ed0e2/README.md) and [DeBERTa](https://huggingface.co/scianek/gec-deberta-v3-large/blob/560173a48818b07b39cdb9f1e70a72e869230146/README.md) cards report cLang-8 fine-tuning and early stopping on BEA development F₀.₅. This makes BEA development a selection set for all five. Although the checkpoints carry MIT metadata, [cLang-8](https://github.com/google-research-datasets/clang8#license) is a research and education release under CC BY-NC-SA 4.0. Its source sentences require separate access. We could not audit training overlap directly. Review training and deployment rights before commercial release.

Reproduce the counts after [preparing the corpora](../bench/README.md) and exporting CTSEG.

```python
import itertools, json, statistics, unicodedata
from pathlib import Path
from bench.outcomes import full_annotations
from bench.run import cases
from study.ctseg import pairs

sets = {name: cases(name) for name in ("conll14", "jfleg", "writer")}
sets["cweb"] = full_annotations()
sets["technical"] = list(
    map(json.loads, Path("bench/data/technical.jsonl").read_text().splitlines())
)
sets["ctseg"] = [{"text": p.source, "refs": p.refs} for p in pairs()]
unique = {}
for name, rows in sets.items():
    text = [r["text"] for r in rows]
    unique[name] = {
        " ".join(unicodedata.normalize("NFKC", x).split()).casefold() for x in text
    }
    changed = [{ref != r["text"] for ref in r["refs"]} for r in rows]
    print(
        name,
        len(rows),
        statistics.median(len(x.split()) for x in text),
        changed.count({False}),
        changed.count({True, False}),
        changed.count({True}),
        len(unique[name]),
    )
assert all(unique[a].isdisjoint(unique[b]) for a, b in itertools.combinations(sets, 2))
```
