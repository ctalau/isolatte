# English grammar checking under desktop and GPU constraints

Isolatte research study · 26 December 2026 · English (US) · Reproducible experiments

## Abstract

A grammar checker can score well on learner essays while interrupting writers on ordinary prose. We test this trade-off in ten configurations built from five December 2026 edit taggers. Each processes the same 12,160 inputs. We score complete CoNLL-2014, JFLEG and CWEB test sets, 263 controlled grammar items with paired controls, and a technical diagnostic. We rescore six published systems, integrate one candidate into an editor and test it against seven alternatives on 1,020 further technical inputs.

**No tested configuration establishes a new overall state of the art.** Our three-encoder ensemble reaches 66.78 M² on CoNLL against a reproduced 72.76. A one-pass version calibrated for web prose reaches 43.47 ERRANT F₀.₅ on full CWEB against a published 45.57. The ensemble recovers almost twice as many agreed web edits but intervenes on nearly four times as many sentences left intact by both annotators.

## Main finding

**Choose Editor for a private pilot.** It corrected 195 of 803 agreed website errors and changed 204 of 4,335 accepted sentences. Standard LanguageTool corrected 183 and changed 697. With the same client safeguards, LanguageTool intervened slightly less often but recovered only 134. Sections 10–12 explain the choice, costs and remaining failures.

![Figure 1. Agreed CWEB repairs and interventions on unchanged inputs](results/overview.svg)

*Figure 1 · Both axes use percentages. Selected configurations are shown. Higher recovery and fewer interventions are preferable. A valid alternative phrasing can count as an intervention.*

## Research materials

[Model and LLM evidence](Frontier.md) · [Commercial product studies](Products.md) · [Dataset assessment](Datasets.md) · [Paired uncertainty](Inference.md) · [Methods and code](README.md)

---

## 1. The published frontier

### 1.1 What is comparable?

We searched the ACL Anthology, arXiv and primary journal papers through 26 December 2026. A title screen returned 81 matches for 2025–26, supplemented by benchmark and citation searches. We retained identifiable English evaluations and separated public predictions, paper results and direct runs. This targeted review can miss recent releases. [Search criteria and original tables](Frontier.md)

CoNLL below uses M² on the full test with two original references. BEA uses ERRANT on the blind test. Each column reports F₀.₅ on a 0–100 scale. A high score favors accurate minimal corrections. Latency and memory vary widely across these methods.

| Published system | Method | CoNLL | BEA |
|---|---|---:|---:|
| GECToR-2024 | Edit tagging | 66.00 | 73.10 |
| EPO Mistral 7B | Fine-tuning | 70.26 | 75.91 |
| Gemma 2 27B | Fine-tuning | 68.89 | 78.70 |
| Seven-system vote | Ensemble | 71.80 | **81.40** |
| Vote + GRECO + GPT-4 | Ranking | **72.80** | 81.10 |
| Qwen3 8B | Prompt, 5 sentences | 59.76 | 68.84 |
| GPT-4.1 mini | Prompt, 60 | 65.15 | 73.83 |
| Claude Sonnet 4.6 | Prompt, 60 | 64.35 | 74.59 |
| GPT-5.4 | Prompt, 15 | 65.53 | 74.36 |
| Gemini 3.1 Pro | Prompt, 15 | **67.08** | **78.32** |

*Sources · [Omelianchuk et al. 2024, Tables 2 and 4](https://aclanthology.org/2024.bea-1.3.pdf#page=7), [Liang et al. 2025, Table 2](https://aclanthology.org/2025.coling-main.229.pdf#page=6), [Staruch et al. 2025, Table 7](https://aclanthology.org/2025.bea-1.9.pdf#page=8) and [Karpo and Chernodub 2026, Table 3](https://aclanthology.org/2026.findings-emnlp.1049.pdf#page=9). The best rows on the two tests use different ensembles.*

### 1.2 What transfers to an editor?

Prompt choice changes the comparison. Karpo and Chernodub report 48.30 on CoNLL and 56.45 on BEA for unoptimized single-sentence Gemini 3.1 Pro. Instructions limiting the scope of edits, examples and a 15-sentence context raise those results to 67.08 and 78.32. A single active sentence rarely has that context available.

[Goto et al. 2026, Table 2](https://aclanthology.org/2026.bea-1.60.pdf#page=6) report 46.9 for DeBERTa GECToR on generic websites, versus 38.5 for greedy Qwen3 8B and 42.9 with eight-way edit voting. This motivates testing small parallel taggers alongside larger generative systems. We found no matched English GEC paper result for GPT-6 Luna or DeepSeek V4.1 Flash 1214 in this search.

**Typed decisions.** A Jev-style [decision model](https://arxiv.org/abs/2610.17205) can score a supplied choice. In our earlier [open Kev 4B experiment](../bench/KEV.md), the binary filter retained 54 of 279 unanimously edited sentences and flagged 13 of 1,249 untouched sentences in a CWEB sample. At threshold 0.5 it would discard most opportunities before correction. Candidate ranking remains an open question.

---

## 2. Commercial products in academic studies

Product results in this study come exclusively from academic papers. We retain the product names, data vintage and grading protocols they report. The API tariff in Section 9 is only a cost assumption. No vendor blog, internal product trial or unrelated research checkpoint contributes to the product scores.

### 2.1 Direct comparison against language models

[Lin, Ngo and Chen 2026, Table 1](https://doi.org/10.1007/s42321-026-00236-4) compare 560 erroneous textbook sentences. When a system offered alternatives, the researchers selected the closest to the answer key. Extra flags concern acceptable spans inside those erroneous sentences.

| System as reported | Detected | Repaired | Repair % | Extra flags |
|---|---:|---:|---:|---:|
| ChatGPT-4 | 548 | 522 | 93.21 | 13 |
| ChatGPT-3.5 | 520 | 489 | 87.32 | 13 |
| Claude 3 | 516 | 488 | 87.14 | 15 |
| Gemini | 519 | 473 | 84.46 | 27 |
| Grammarly Premium | 357 | 324 | 57.86 | 12 |

These are author-reported counts. They cannot establish how often a checker interrupts an error-free sentence. Some subtotals in the paper do not reconcile. We do not infer missing confusion-matrix entries.

### 2.2 What the other papers actually measured

**Google Docs.** [Virtanen and Toshevska 2025](https://doi.org/10.1109/MIPRO65660.2025.11132067) report 65.86 BEA F₀.₅ for Docs and 60.2 for Gemini. Only the abstract was accessible. It omits Word’s score and details needed to establish scorer compatibility.

**Microsoft Word.** In [John and Woll 2020, Tables 4–7](https://files.eric.ed.gov/fulltext/EJ1258089.pdf#page=11), Word detected 18 of 358 target grammar errors with 13 false alarms across 50 essays. Grammarly detected 106 with four. A narrower study reports 85% agreement-error detection for Word Editor on five research articles. [Alshayban 2024](https://www.sciedu.ca/journal/index.php/wjel/article/viewFile/25155/16315#page=4)

**Grammarly.** [Koltovskaia et al. 2026, Table 2](https://doi.org/10.1016/j.jslw.2026.101283) evaluated the **2020** free service on 53 drafts. Of 2,330 errors, it flagged 1,181 and proposed 1,167 valid repairs. Of 1,280 flags, 99 were invalid. [Abu Qub’a et al. 2024](https://doi.org/10.1016/j.heliyon.2024.e34893) classified 1,196 correctness alerts on published articles as 57 genuine errors, 911 optional changes and 228 harmful suggestions. The distinction matters for names and acronyms.

No study here ranks the December 2026 product builds on shared inputs. We found no paper reporting current Word, Docs or Grammarly quality, p95 latency and peak RAM on the same material. [Evidence audit](Products.md)

---

## 3. Experimental design

### 3.1 Which data should drive a product decision?

| Dataset | Rows | Unanimously unchanged | Best use |
|---|---:|---:|---|
| CWEB full | 6,845 | 4,335 | Risk on ordinary web prose |
| CoNLL-2014 | 1,312 | 136 | Published minimal-edit results |
| JFLEG | 747 | 32 | Optional fluency review |
| CTSEG | 1,578 | 0 | Specific grammar constructions |
| Paired CTSEG controls | 1,578 | Derived | Stability of accepted repairs |
| Technical English | 100 | 50 | Acronyms and regressions |

The shared input set contains 12,160 records. CWEB is the primary product test because it has the most opportunities for unnecessary interventions. Its generic and sponsored websites still differ from issue reports or live typing. Learner essays reward recall on unusually dense errors. JFLEG has four fluency references and rewards rewriting. CTSEG overrepresents rare constructions by design. The technical set has already been inspected and cannot serve as a fresh holdout. We made no blind BEA-2019 submission.

[Dataset provenance and overlap checks](Datasets.md) cover the original releases, including 2025–26 alternatives. We found no exact cross-set source overlap after normalization across the six original sets audited there. The added CTSEG controls are intentionally related. Pretraining overlap is unknown.

### 3.2 Endpoints

Our engines receive natural prose, one sentence at a time for quality scoring. A proposed correction receives credit for matching the source span and an accepted replacement. Span detection drops the replacement requirement. These outputs represent actionable changes and omit underlines without fixes.

**Precision** is the fraction of proposals matching references. **Recall** is the fraction of selected reference edits recovered. **F₀.₅** equals 5TP / (5TP + 4FP + FN). A nonmatching proposal can be correct English. We therefore also count changes on untouched inputs, and exact repair of edits independently specified by two annotators. Human-adjudicated false-positive rates remain unknown.

We use the original two-annotator CoNLL noalt test, JFLEG’s GLEU script with 500 draws and ERRANT 3.0.2 for CWEB. We recover original token boundaries where source text survives. Tokenization of modified text can differ across papers. [Scoring protocol](../bench/SCORING.md)

### 3.3 Intervention targets

We set engineering goals of ≤200 MB worker peak RSS, ≤50 ms warm short-sentence p95 on CPU and ≤100 ms server processing p95 per paragraph. For background proofreading we target at most 5% changes on accepted web inputs. We selected these design targets for this experiment. User preferences remain unmeasured. Section 12 adds a single-user UI trace. Concurrent load and user tolerance remain open.

---

## 4. Implementations and comparable scores

We implemented a common editor around [Ścianek’s December checkpoints](Datasets.md#overlap-and-leakage-audit). The models predict actions on tokens. We preserve unchanged whitespace, protect dictionary terms from direct replacement, skip edits to numbers and stop cycles. Incoming strings are split into words and clitics. For each token we decode its first subword. Terms can be provided locally, for example ChatGPT, LLM and slop. The main tests use an empty personal dictionary. Section 10 details Editor and LT + safeguards.

**CPU.** Live takes one guarded DistilBERT pass. Compact permits three passes. Base substitutes BERT. Quiet learns an acceptance filter on web development data. Assist uses that filter with a fixed cutoff and falls back to existing rules for acronyms, repeated function words and spacing. Both encoders use per-channel INT8 with floating-point output heads and external tensors.

**GPU.** Fast and Guard use ELECTRA-large. Ensemble, Selective and Web also use RoBERTa-large and DeBERTa-v3-large. We align their distinct label IDs by edit name, project only word starts, average posterior distributions and iterate only changed sentences for Ensemble. Selective, Web and Guard make one pass. Web and Guard apply separately fitted filters. [Implementation details](README.md)

*Table 1 · scores · Full tests, with 0–100 scores*

| Profile | P | R | M² | GLEU | CTSEG | Web | Mean | Web G |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LT Dec | 52.01 | 11.59 | 30.64 | 51.15 | 27.64 | 16.58 | 11.66 | 21.40 |
| Desktop v1 | 61.59 | 9.49 | 29.35 | 48.56 | 21.81 | 24.81 | 13.64 | 28.79 |
| Review v1 | 69.41 | 33.35 | 57.07 | 55.62 | 59.26 | 34.48 | 21.68 | 38.18 |
| Quiet | 80.57 | 11.56 | 36.73 | 43.60 | 12.06 | 27.35 | 13.86 | 27.50 |
| Assist | 76.84 | 23.81 | 53.16 | 48.46 | 42.43 | 29.96 | 18.02 | 32.31 |
| Live | 73.61 | 28.45 | 55.87 | 50.56 | 58.75 | 27.08 | 16.84 | 30.35 |
| Compact | 65.01 | 44.47 | 59.51 | 57.32 | 61.49 | 23.13 | 15.19 | 24.94 |
| Base | 66.08 | 46.13 | 60.82 | 57.93 | 65.45 | 26.33 | 17.11 | 27.88 |
| Guard | 85.97 | 19.05 | 50.49 | 46.26 | 47.36 | 34.78 | 17.93 | 37.67 |
| Fast | 69.33 | 47.34 | 63.44 | 56.33 | 70.58 | 32.54 | 20.60 | 35.59 |
| Web | 82.32 | 28.60 | 59.84 | 50.02 | 59.49 | 43.47 | 25.76 | 45.56 |
| Selective | 80.83 | 36.01 | 64.72 | 52.12 | 70.55 | 41.71 | 24.96 | 45.67 |
| Ensemble | 71.73 | 52.32 | 66.78 | 60.00 | 75.03 | 36.22 | 23.76 | 39.09 |
| LT + safeguards | 57.83 | 6.74 | 23.00 | 43.90 | 27.51 | 29.02 | 17.50 | 33.81 |
| Editor | 82.33 | 28.75 | 59.97 | 50.24 | 59.49 | 43.32 | 25.81 | 45.33 |

P, R and M² refer to CoNLL correction. CTSEG is macro item M². Web uses combined CWEB references. Mean averages separate annotator F₀.₅ scores. Web G restricts combined scoring to generic websites. LT Dec is the local LanguageTool snapshot of 25 December. Desktop v1 and Review v1 are the existing Isolatte systems. We reuse their frozen standard-test reports and run CTSEG separately.

[Flachs et al. 2020, Tables 6 and 9](https://aclanthology.org/2020.emnlp-main.680.pdf#page=11) report **45.57 combined and 30.00 mean** for one web-adapted model. Mixing those columns would create a spurious 15.57-point gap. Their training regimen and tokenization differ from ours.

---

## 5. Error detection and intervention risk

*Table 2 · alarms · All 6,845 website sentences*

| Profile | Hit | Extra | Miss | Det R | Fix P | Fix R | Agreed | Changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LT Dec | 395 | 1650 | 1136 | 25.80 | 15.65 | 21.74 | 183 | 697 |
| Desktop v1 | 184 | 230 | 1222 | 13.09 | 36.23 | 10.97 | 86 | 99 |
| Review v1 | 660 | 972 | 1162 | 36.22 | 34.87 | 33.00 | 229 | 424 |
| Quiet | 170 | 223 | 1262 | 11.87 | 41.73 | 11.50 | 71 | 123 |
| Assist | 417 | 810 | 1199 | 25.80 | 31.73 | 24.50 | 156 | 387 |
| Live | 441 | 987 | 1197 | 26.92 | 27.71 | 24.81 | 167 | 490 |
| Compact | 992 | 3037 | 1063 | 48.27 | 20.70 | 43.60 | 294 | 1203 |
| Base | 1063 | 2778 | 1063 | 50.00 | 23.80 | 45.93 | 306 | 1131 |
| Guard | 235 | 189 | 1240 | 15.93 | 51.76 | 15.04 | 98 | 100 |
| Fast | 1040 | 1877 | 1084 | 48.96 | 30.44 | 44.96 | 287 | 854 |
| Web | 471 | 396 | 1173 | 28.65 | 50.87 | 27.48 | 191 | 198 |
| Selective | 585 | 612 | 1157 | 33.58 | 45.11 | 32.05 | 204 | 301 |
| Ensemble | 1178 | 1895 | 1004 | 53.99 | 33.81 | 50.71 | 367 | 780 |
| LT + safeguards | 267 | 403 | 1190 | 18.33 | 35.67 | 16.62 | 134 | 188 |
| Editor | 477 | 411 | 1169 | 28.98 | 50.34 | 27.82 | 195 | 204 |

Hit, Extra and Miss count exact **spans** detected, unmatched and missed. Det R is detection recall. Fix P and Fix R require the proposed replacement too. ERRANT selects the best reference for each sentence using cumulative counts, so the selected number of edits can vary across engines. Extra counts disagreements with the selected reference.

Agreed counts exact repairs among 803 edits with identical span, replacement and category from both annotators. Changed counts any intervention on 4,335 sentences left intact by both. These fixed denominators make coverage and writer interruption comparable across engines.

### 5.1 What the filter learns

We fit a logistic regression on 20 features including model confidence, action type, casing and token position. Exact token changes supported by either reference count as positives in training. A source hash partitions CWEB-G development text into 2,591 training sentences and a calibration pool with 811 unanimous negatives. No test annotation enters fitting. We calibrate the maximum candidate score per negative sentence. Quiet and Guard target 2% and Web targets 4%. Exploratory policies were added after earlier benchmark runs, so these results need independent confirmation.

### 5.2 The price of fewer interruptions

Moving from Fast to Guard cuts interventions from 854 to 100 and agreed repairs from 287 to 98. Web preserves more repairs than Guard while changing 198 of 4,335 accepted inputs (4.57%). Quiet interrupts 2.84%. The requested calibration rates do not transfer exactly across domains.

Web finds 471 exact error spans and repairs 441 edits under combined scoring. The iterative Ensemble finds 1,178 spans and repairs 1,039 edits, but produces 2,034 unmatched repairs. For prose with sparse errors, the cost of those extra proposals determines whether the additional coverage is desirable.

---

## 6. Controlled errors and paired comparisons

[CTSEG, Koyama et al. 2025](https://aclanthology.org/2025.acl-long.1026.pdf) supplies six erroneous sentences for each of 263 grammatical items. We separately feed the first accepted reference for each as a control, with opaque IDs. We score the original 1,578 inputs by the paper’s macro M² protocol and report our paired diagnostic separately.

*Table 3 · controlled · Pair outcomes and independent technical examples*

| Profile | Macro R | Touched | Exact | Control | Joint | Tech | Clean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LT Dec | 15.44 | 362 | 226 | 18 | 225 | 29 | 7 |
| Desktop v1 | 11.01 | 261 | 157 | 6 | 157 | 31 | 1 |
| Review v1 | 42.24 | 924 | 612 | 77 | 598 | 40 | 1 |
| Quiet | 4.96 | 120 | 69 | 17 | 69 | 8 | 0 |
| Assist | 23.06 | 497 | 346 | 59 | 339 | 22 | 2 |
| Live | 39.30 | 837 | 575 | 128 | 539 | 28 | 3 |
| Compact | 55.45 | 1235 | 713 | 262 | 690 | 31 | 13 |
| Base | 59.44 | 1277 | 798 | 218 | 778 | 36 | 7 |
| Guard | 26.62 | 579 | 404 | 43 | 397 | 19 | 0 |
| Fast | 66.88 | 1416 | 950 | 198 | 896 | 38 | 0 |
| Web | 38.54 | 793 | 586 | 67 | 575 | 28 | 0 |
| Selective | 54.26 | 1080 | 817 | 124 | 776 | 34 | 0 |
| Ensemble | 71.51 | 1399 | 1006 | 190 | 984 | 37 | 1 |
| LT + safeguards | 15.31 | 356 | 224 | 15 | 223 | 27 | 0 |
| Editor | 38.54 | 793 | 586 | 67 | 575 | 30 | 0 |

Macro R is mean item recall in points. Touched counts any change to an erroneous source, Exact counts a full accepted correction, Control counts interventions on the 1,578 paired controls, and Joint requires both an exact fix and an unchanged control. Tech and Clean count exact fixes and changed controls on the two 50-sentence technical subsets.

### 6.1 What a high score buys

The original CTSEG paper reports 71.66 macro F₀.₅ for GECToR, 76.53 for a Transformer and 83.64 for GPT-4-0613. Our Ensemble scores 75.03 and reaches joint success on 984 pairs. It also changes 190 accepted controls. The paper does not publish that paired endpoint. Input tokenization and training overlap limit comparison.

### 6.2 Paired uncertainty

We resample whole grammar items 20,000 times, preserving all six pairs and the same item indices across systems. Relative to LT Dec, Live gains 19.90 percentage points in joint success (95% interval 16.92 to 22.81), with 6.97 points more control changes (5.07 to 8.94). Quiet reduces control changes relative to Live by 7.03 points at the expense of 29.78 points of joint success.

The [paired intervals](Inference.md) reflect sensitivity to the mix of grammar items. They are exploratory and unadjusted for multiple comparisons. Technical examples test behavior on names and short instructions. They carry too little weight to establish a product ranking.

---

## 7. Comparison with released predictions

We downloaded the tokenized predictions from [Pillars of Grammatical Error Correction](https://github.com/grammarly/pillars-of-gec) and ran the same pinned M² scorer used for our local hypotheses. The original annotation file matches byte for byte. Published systems marked with an asterisk were rescored without rerunning their models. Their latency and RAM remain unknown.

*Table 4 · counts · CoNLL-2014 correction counts and F₀.₅*

| CoNLL system | Hit | Extra | Miss | Changed | M² |
| --- | ---: | ---: | ---: | ---: | ---: |
| GECToR-2024 * | 1218 | 407 | 1508 | 8 | 66.01 |
| Vote (7) * | 1217 | 237 | 1447 | 4 | 71.76 |
| Vote + ranking * | 1269 | 243 | 1403 | 4 | 72.76 |
| LT Dec | 259 | 239 | 1976 | 6 | 30.64 |
| Desktop v1 | 202 | 126 | 1927 | 5 | 29.35 |
| Review v1 | 860 | 379 | 1719 | 11 | 57.07 |
| Quiet | 253 | 61 | 1935 | 1 | 36.73 |
| Assist | 574 | 173 | 1837 | 6 | 53.16 |
| Live | 689 | 247 | 1733 | 8 | 55.87 |
| Compact | 1206 | 649 | 1506 | 17 | 59.51 |
| Base | 1280 | 657 | 1495 | 18 | 60.82 |
| Guard | 429 | 70 | 1823 | 0 | 50.49 |
| Fast | 1334 | 590 | 1484 | 18 | 63.44 |
| Web | 703 | 151 | 1755 | 3 | 59.84 |
| Selective | 932 | 221 | 1656 | 3 | 64.72 |
| Ensemble | 1497 | 590 | 1364 | 15 | 66.78 |

Changed counts modified token sequences on the same 136 sources with no annotated edit. M² selects a compatible annotator per sentence. The differences in gold totals are expected. Exact match with a gold edit and grammatical acceptability remain distinct outcomes.

### 7.1 Why a recall-only comparison misleads

The published seven-system vote and GECToR-2024 recover almost the same number of reference edits. Voting removes 170 unmatched proposals. That alone helps explain the gain from 66.01 to 71.76. The ranked system reaches **72.76**, reproducing the reported 72.8 after rounding. We obtained 67.57 on one fine-tuned Llama file versus 67.9 in the paper and could not establish the reason. [All six replications](Frontier.md#independent-rescoring-of-paper-predictions)

Our strongest CoNLL run reaches 66.78, 5.98 points behind the reproduced best. It is also 0.30 below the optimized Gemini 3.1 Pro paper result. These differences do not quantify statistical significance. The implementations use different context lengths, and the papers do not report the same deployment costs.

---

## 8. Response time and memory

### 8.1 Desktop CPU

*Table 5 · cpu · Decimal MB and milliseconds, one worker at a time*

| Profile | Files | RAM | Start | Type 95 | Short 50 | Short 95 | Para 95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Quiet | 82.2 | 188.4 | 444 | 13.8 | 10.4 | 17.2 | 179.6 |
| Assist | 82.2 | 190.8 | 441 | 12.1 | 10.5 | 13.8 | 157.9 |
| Live | 82.2 | 177.6 | 636 | 9.3 | 10.1 | 12.5 | 153.0 |
| Compact | 82.2 | 181.0 | 356 | 24.7 | 18.1 | 34.4 | 298.8 |
| Base | 125.3 | 229.3 | 557 | 48.5 | 32.8 | 58.6 | 521.2 |

Files cover the model, tokenizer, config and optional gate. RAM is Linux process high-water RSS including Python and the runtime during this replay. Start measures process launch through first reply. Type 95 is p95 over 499 growing sentence prefixes. Short uses 100 complete technical sentences. Para 95 measures 245 paragraphs as serial calls over their known sentence boundaries. We measured worker pipes on an AMD EPYC 9V74, two inference threads and a four-CPU quota. These CPU timings exclude GUI rendering, debounce and sustained laptop use.

[Ge et al. 2022, Table 5](https://aclanthology.org/2022.emnlp-main.741.pdf#page=8) report EdgeFormer at 50.8 CoNLL, 42 MB peak and 51 ms **mean** on a two-core Xeon configuration. Model memory and worker RSS differ. The measurements do not support claiming a hardware speedup or identifying the shipping Word model.

### 8.2 GPU service

*Table 6 · gpu · Decimal GB, milliseconds and sequential paragraphs per second*

| Profile | RAM | Alloc | Res. | Short 95 | Para 50 | Para 95 | Req/s | HTTP 95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Guard | 2.7 | 0.71 | 0.93 | 14.3 | 15.3 | 16.9 | 65.0 | 479 |
| Fast | 2.71 | 0.71 | 0.75 | 14.5 | 15.5 | 17.0 | 64.2 | 395 |
| Web | 3.84 | 2.4 | 2.76 | 54.6 | 55.9 | 60.1 | 17.9 | 449 |
| Selective | 3.84 | 2.4 | 3.79 | 50.7 | 54.9 | 58.7 | 18.1 | — |
| Ensemble | 3.84 | 2.4 | 2.45 | 105.5 | 160.0 | 171.7 | 7.0 | 676 |

Two RTX A5000 Community workers at USD 0.16/hour ran BF16. RAM is process high-water RSS at serving measurement. Alloc and Res. are peak allocated and reserved CUDA tensor memory, excluding part of the driver footprint. Allocator caches and RSS can carry over between profiles. Para combines the known sentences of one paragraph into a batch. Req/s is inverse mean service time at one request in flight. It excludes queuing, networking and load spikes.

HTTP 95 covers 49 warm serial paragraph round trips through the RunPod proxy from this workspace. The remaining profile has no HTTP sample. All single-pass configurations meet the 100 ms service target. **No measured network route passes that same goal.** Offline quality runs use batches up to 32. Of 272 sentences in the HTTP sample, zero to four outputs per profile differed from offline results. Each GPU quality run abstained on nine unalignable or overlength passes. All inputs remain in the denominator.

---

## 9. Cost model and deployment decisions

### 9.1 When is hosted inference cheaper?

We tokenized 245 real paragraphs averaging 112 words with the [V4.1 Flash 1214 tokenizer](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214). Mean content length was 125.93 tokens, plus 39 for the instruction. We model non-thinking output of equal length or a hypothetical 16-token edit list. The [DeepSeek tariff](https://api-docs.deepseek.com/quick_start/pricing/) gives peak prices of USD 0.30 per million uncached input tokens, 0.006 for hits and 1.20 for output, halved off peak. This is a pricing calculation. We made no commercial product calls in this study.

| Scenario | Peak USD / 1k | Off-peak / 1k | Break-even req/s, off-peak |
|---|---:|---:|---:|
| Full return, no cache | 0.20060 | 0.10030 | 0.443 |
| Full return, cached prompt | 0.18913 | 0.09456 | 0.470 |
| Full return, all input cached | 0.15211 | 0.07605 | 0.584 |
| 16 output tokens, cached prompt | 0.05721 | 0.02861 | 1.554 |

For an always-on GPU, cost per thousand equals 1,000 × hourly rent / (3,600 × average completed requests per second). At 0.1 requests/s this is USD 0.4444, at one it is USD 0.0444 and at five it is USD 0.00889. This includes idle GPU time. Extra replicas, storage, ingress infrastructure, operations and redundancy raise the threshold. Message wrappers, actual output length and cache hits affect API cost. No quality equivalence or measured DeepSeek latency is assumed. [Cost assumptions](results/cost.json)

### 9.2 What each platform permits

**Desktop.** Quiet is the only new CPU mode meeting our three targets for RAM, short requests and low intervention. It repairs just 71 of 803 agreed edits. Compact recovers 294 but changes 27.75% of untouched inputs. We tested the two modes in one resident worker. The [mixed replay](results/mixed-worker.json) peaked at 189.1 MB. Warm p95 was 14.2 ms per short sentence in Quiet and 312 ms per paragraph in Compact. All 1,405 completed sentence responses matched the separate runs. Full application RSS on laptops and user tolerance still need testing.

**Hosted.** One Web pass fits our service target. The iterative Ensemble exceeds it. At two requests/s, compute costs USD 0.0222 per thousand, below the off-peak short edit scenario. Web took 60.1 ms p95 on the server and 449 ms end to end. Require a closer serving region and an end-to-end load test before promising interactive latencies. At low traffic the dedicated GPU can cost more than an API.

**Limits.** The pinned models declare MIT licensing but cite cLang-8 training data with research and non-commercial conditions. [Verify downstream rights](Datasets.md#overlap-and-leakage-audit) before distributing weights or selling inference. Human judgments of harm and time saved remain missing. We next freeze one editor policy, compare it with working open-source configurations and assess transfer to new technical prose.

---

## 10. Choosing what to underline

### 10.1 The same client over two different engines

**Editor** runs one Web pass, then reconstructs suggestions as separate edits. Local checks cover acronym agreement, repeated function words and swapped adjacent letters. Only a lowercase word of 5–24 letters with that precise first Hunspell suggestion qualifies for the spelling rule. The client protects personal terms, identifiers, URLs and inline code. We fixed these rules after earlier benchmarks and before testing the new Python inputs.

**LT + safeguards** applies this same client to the December LanguageTool snapshot with its general spelling rule disabled. We added this comparison after seeing how often default dictionaries flag technical text. LibreOffice here uses its English Hunspell and Lightproof services. Its optional LanguageTool integration is separate. All runs score actionable first choices with empty personal dictionaries. [Baseline settings](../RESULTS.md#what-ran)

*Table 7 · interventions · Full CWEB, paired by input*

| System | Det R | Fix P | Fix R | F₀.₅ | Agreed | Changed | Per 1k |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Editor | 28.98 | 50.34 | 27.82 | 43.32 | 195 | 204 | 2.73 |
| Web | 28.65 | 50.87 | 27.48 | 43.47 | 191 | 198 | 2.65 |
| LT Dec | 25.80 | 15.65 | 21.74 | 16.58 | 183 | 697 | 9.33 |
| LT + safeguards | 18.33 | 35.67 | 16.62 | 29.02 | 134 | 188 | 2.52 |
| LibreOffice 26.8 | 13.82 | 3.01 | 6.91 | 3.40 | 57 | 1137 | 15.21 |
| Hunspell + LT 6.8 | 27.00 | 8.91 | 21.34 | 10.08 | 180 | 1209 | 16.18 |
| Desktop v1 | 13.09 | 36.23 | 10.97 | 24.81 | 86 | 99 | 1.32 |

Detection recall, correction precision, recall and F₀.₅ use ERRANT. Agreed counts exact repairs out of 803. Changed counts modified sentences among 4,335 untouched by both annotators. The last column normalizes those counts per 1,000 words of accepted prose.

### 10.2 Where the evidence is strongest

Against standard LanguageTool, Editor changed **493 fewer accepted sentences**, a 71% reduction. The paired difference per 1,000 words was −6.60 [−7.32, −5.89]. Its 12 extra agreed repairs give a recall difference of +1.49 points [−2.60, +5.45]. Either system could have higher recall. The two recovered just 69 identical repairs and both missed 494.

Against protected LanguageTool, Editor recovered **61 more agreed edits**, +7.60 points [3.82, 11.30]. Its intervention rate was slightly higher, +0.21 per 1,000 words [−0.27, +0.71]. The two strongest differences above survive Holm adjustment at p below 0.001. Intervals use 20,000 paired bootstrap draws over normalized source clusters. [Paired analysis and tests](PairedWeb.md)

On CTSEG, Editor restored 575 of 1,578 erroneous inputs while also preserving the corresponding control, compared with 225 for standard LanguageTool. It changed 67 controls versus 18. Even a strong grammar score can come with more needless edits.

---

## 11. Transfer to technical writing

### 11.1 A separate test on recent documentation

We drew short passages from the 8 December release of Python 3.15.3 documentation. A separate process constructed six equal groups of 60 errors, one per source sentence, on 108 pages. We kept each original and sampled another 300 unmodified passages from 73 other pages. Systems received all 1,020 inputs individually with opaque IDs. No normalized input duplicated the earlier evaluations. Previous versions may be in training data. [Sampling, mutations and license](EditorData.md)

*Table 8 · python · One planted error per pair, counts across 360 pairs and 300 separate controls*

| System | Hit | Fix | Other | Exact | Joint | Paired | Separate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Editor | 257 | 252 | 26 | 240 | 234 | 27 | 12 |
| Web | 176 | 173 | 22 | 164 | 159 | 27 | 12 |
| LT Dec | 255 | 227 | 240 | 143 | 142 | 153 | 143 |
| LT + safeguards | 248 | 238 | 28 | 230 | 229 | 19 | 14 |
| Hunspell + LT 6.8 | 252 | 222 | 415 | 93 | 92 | 230 | 198 |
| LibreOffice 26.8 | 138 | 128 | 372 | 54 | 54 | 224 | 195 |
| Harper 2.13 | 205 | 179 | 331 | 93 | 93 | 182 | 167 |
| Desktop v1 | 282 | 266 | 43 | 248 | 248 | 27 | 25 |

**Hit** counts an overlapping token change. **Fix** requires the intended token repair, allowing unrelated edits. **Other** counts additional or incorrect token changes. **Exact** requires recovering the entire original string. **Joint** also requires leaving its paired original alone. **Paired** and **Separate** count changes on the 360 originals and 300 independent controls. Some published sentences have genuine defects.

### 11.2 What the extra spelling checks buy

Editor and standard LanguageTool touched similar numbers of error locations. Editor repaired 252 against 227, with 26 other token edits against 240. The gap in exact restoration therefore overstates the difference in targeted correction. Joint success improved by 25.6 percentage points [18.5, 32.6] against standard LanguageTool and by an inconclusive 1.4 points [−3.9, 7.0] against protected LanguageTool.

Editor gained 76 exact recoveries over raw Web, 40 in spelling and 36 in repetition. It restored 55 of 60 agreement errors and 36 infinitive errors against 41 and 12 for protected LanguageTool. It lost on articles, 44 versus 55, and repetition, 37 versus 57. Both restored only 24 modal errors.

**Desktop v1 won on exact recoveries**, 248 to 240. Editor changed fewer independent controls, 12 to 25, a difference of −4.3 points [−8.1, −0.7]. These are exploratory page bootstrap intervals. The test stresses local mistakes in short passages. It says little about an author's natural error mix, tone, discourse or time saved. [Results by error type, timing and uncertainty](EditorResults.md)

---

## 12. One choice for the editor

### 12.1 How often would the checker be wrong?

Both CWEB annotators accepted 74,735 words. We inspected every intervention there from Editor and protected LanguageTool. Two blinded AI reviewers independently classified 384 distinct original–proposal pairs, including eight shared by both systems. They agreed on 341 of 384 labels, with Cohen’s κ of 0.83. Their judgments may be correlated. No human panel reviewed the proposed changes.

| Configuration | Changed | Both helpful | Both harmful | Either harmful | Both harmful / 1k words |
|---|---:|---:|---:|---:|---:|
| Editor | 204 | 57 | 36 | 41 | 0.48 |
| LT + safeguards | 188 | 51 | 33 | 36 | 0.44 |

The audit gives **no evidence of a harm advantage over protected LanguageTool**. It also shows why counting every change as a false alarm would mislead. Optional changes can still distract. For the unmodified systems, a separate blinded sample found both reviewers judged 13 of 60 Web proposals and 38 of 60 LanguageTool proposals harmful. [Full audit](EditorAudit.md) · [Earlier sample](WebAudit.md)

### 12.2 What a writer sees

After a 250 ms pause, the client checks finished sentences in the background. It skips fenced code and defers the sentence being edited under the caret. Writers can check a fragment on demand, accept an individual change, undo it, dismiss that occurrence or teach a term such as slop. The editor discards stale results and never applies changes automatically.

We simulated a pause at every character of the 1,020 technical inputs. Of 114,924 unfinished prefixes, 198 triggered early requests, often at internal periods. Repeating the final check added zero requests. On 1,019 single-unit inputs the client reproduced every stored result. One quotation split differently. All 304 tested dismissals stayed dismissed on immediate recheck. This replay used recorded GPU replies. It measures client behavior only. [Replay protocol](EditorAudit.md)

### 12.3 Decision

**Pilot Isolatte Editor in inline mode, backed by the private Web service.** Compared with standard LanguageTool it interrupts less on accepted web prose. Against protected LanguageTool it recovers more real web corrections at a similar interruption rate. The offline prototype misses too many of those edits. We still miss 608 of 803. Current Word, Docs and Grammarly have no matched results here.

On a Community RTX A4500 over HTTPS, all 102 live Tk results matched the offline run. From the final period to a visible result including debounce took **567 ms median and 773 ms p95**. The round trip alone took 483 ms p95. Client peak RSS was 84.7 MiB with the test harness. [UI trace](EditorAudit.md#measuring-time-to-visible-feedback)

Use a nearby server. Measure dismissals, harm and time saved with consenting writers before rollout. Keep hosting opt-in and resolve training-data rights first. [Run the prototype](README.md#editor-pilot)
