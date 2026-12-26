# Published evidence on commercial checkers and deployment

*Evidence through 26 December 2026. English proofreading.*

## Scope and method

This targeted review searched for named products alongside *grammatical error correction*, *BEA*, *CoNLL*, *detection*, *false alarms*, *latency* and *on-device inference*. We checked primary journal articles, conference papers and identified preprints. Entries based on an abstract alone are marked. We excluded vendor comparisons, blogs, product documentation and independent API trials. Product evidence requires an identifiable application. For example, [Khalil et al. (2026), §§3.2–3.3 and Table 1](https://llrjournal.com/index.php/11/article/download/878/876) evaluate 300 FCE and NUCLE sentences but describe the systems as tools A, B and C. Their keywords alone cannot attribute a score to Microsoft Editor or Grammarly.

Each comparison below keeps the original denominator and selection procedure. A product version can predate the paper by years. No source reviewed here reports quality, end-to-end p95 latency and peak resident memory together for December 2026 builds of Word, Docs or Grammarly.

## Which studies could we repeat on the original inputs?

* [Sahu et al. (2020)](Sahu.md) released a workbook with 500 questions, acceptable answers and individual product outcomes. Using one suggestion per question, Ensemble matched 176 answers and Editor matched 115. The authors recorded 222 for Grammarly. Spelling accounted for most of our shortfall. This is the closest direct comparison we found. The same appendix explains why we cannot establish the exact CoNLL sample in Wu et al. (2023).
* [Deckert (2026)](Deckert.md) published six annotated academic texts. Ensemble matched 86 of 300 listed targets, including 48 of 60 prepositions. Editor matched 52 targets. Neither matched any of the 120 word choice and collocation targets. The article credits adequate paraphrases under human review, so we keep those results separate from automatic key matches.

Both studies concentrate on errors. [Real web sentences left unchanged by two annotators](PairedWeb.md) are more informative about unwanted edits during typing.

## How many actual errors did the products catch?

### A matched comparison with four language models

[Lin, Ngo and Chen, *English Teaching & Learning*, 8 June 2026, Methods and Table 1](https://doi.org/10.1007/s42321-026-00236-4) tested 560 examples from Longman's *Common Mistakes in English*. Every sentence had a target error. The authors selected the suggestion closest to the key when there were multiple alternatives. The last column counts extra flags on already acceptable parts of these sentences.

| Tool as reported | Errors detected / 560 | Errors repaired / 560 | Repair rate | Extra flags |
|---|---:|---:|---:|---:|
| ChatGPT-4 | 548 | 522 | 93.21% | 13 |
| ChatGPT-3.5 | 520 | 489 | 87.32% | 13 |
| Claude 3 | 516 | 488 | 87.14% | 15 |
| Gemini | 519 | 473 | 84.46% | 27 |
| Grammarly Premium, grammar function | 357 | 324 | 57.86% | 12 |

These scores measure how well each system reproduces textbook corrections under favorable selection. They provide no estimate of the probability of disturbing a clean sentence. The table's detection, successful repair and inaccurate correction counts do not fully reconcile. For example, it reports 548 detections, 522 successes and 15 inaccurate corrections for ChatGPT-4. We retain the reported counts without deriving a confusion matrix. Exposure to textbook examples during model training is also unknown.

### Standard GEC benchmarks

| Paper and protocol | Results within that paper | How far the comparison travels |
|---|---|---|
| [Virtanen and Toshevska, MIPRO 2025, abstract](https://doi.org/10.1109/MIPRO65660.2025.11132067) | BEA F₀.₅ of **65.86 for Google Docs** and 60.2 for Gemini. | Abstract only. Word, ChatGPT and DeepSeek also participated, but their values, exact setup and scorer details could not be verified. No score here can be attributed to DeepSeek 4.1 Flash 1214. |
| [Wu et al., March 2023 preprint, §3.1 and Table 2](https://arxiv.org/pdf/2303.13648#page=2) | CoNLL-2014 precision / recall / F₀.₅ on a 0–100 scale. Grammarly **67.3 / 51.1 / 63.3**, GECToR 71.2 / 38.4 / 60.8, ChatGPT 51.2 / 62.8 / 53.1. | 100 sequential sentences from the **alternate** annotations. The authors repeated Grammarly's Correctness fixes until exhausted. A single-pass evaluation on all 1,312 original noalt sentences differs in three ways. |

The ordering of Grammarly and ChatGPT differs between the two experiments that tested both, Wu et al. and Lin et al. Different model generations, input difficulty, reference sets and treatment of alternative suggestions all changed. The experiments cannot isolate a single explanation.

### Human review of real student work

[Koltovskaia, Saeli and Rahmati, *Journal of Second Language Writing*, March 2026, §§5–7 and Table 2](https://doi.org/10.1016/j.jslw.2026.101283) uploaded 53 argumentative drafts to **Grammarly Free in 2020**. Two coders evaluated grammar, punctuation and spelling. They excluded style-related conciseness and conventions. The paper's precision is based on human assessment of suggestions.

| Issue | Human errors | Flags | Valid flags | Valid repairs | Detection recall |
|---|---:|---:|---:|---:|---:|
| Grammar | 1,590 | 951 | 889 | 877 | 56% |
| Punctuation | 462 | 153 | 143 | 143 | 31% |
| Spelling | 278 | 176 | 149 | 147 | 54% |
| Total | 2,330 | 1,280 | 1,181 | 1,167 | 51% |

Of 1,280 flags, 99 were invalid (7.7%). Of the 2,330 issues, 1,149 went undetected. The authors report 92% flag precision and 91% correction precision. Reporting only the latter hides almost half the errors. This is historical evidence about how to evaluate a checker. A publication date of 2026 does not identify a current deployment.

[Alshayban, *World Journal of English Language* 2024, §3 and Tables 1–2](https://www.sciedu.ca/journal/index.php/wjel/article/viewFile/25155/16315#page=4) sampled 20 formal texts in four groups. In the five research articles, Word Editor detected 85% of agreement errors and 90% of tense errors. Grammarly detected 90% and 85%, respectively. The denominator is all identified errors of each type. Table 1 omits per-category counts, and some examples mix stylistic preferences with grammatical errors. These percentages offer weak evidence for a product ranking.

## How often did the checkers interrupt correct writing?

The distinction between extra alerts and harmful changes is especially important in specialized writing. [Abu Qub’a, Abu Guba and Fareh, *Heliyon* 2024, §4.2, Tables 2 and 8 and conclusion](https://doi.org/10.1016/j.heliyon.2024.e34893) reviewed Grammarly on ten published linguistics papers. Of **1,196 correctness alerts**, they judged 57 genuine errors, 911 optional choices and 228 suggestions that would introduce an error. Among 111 harmful spelling suggestions, 41 involved technical terms, acronyms or abbreviations and 48 involved examples in other languages. The authors did not systematically assess misses. Their counts motivate separate tests of protected terminology, edits nearby and genuine misspellings of unfamiliar terms.

Two other studies show why opportunity counts matter.

* [John and Woll, *CALICO Journal* 2020, §§3–4, Tables 4–7](https://files.eric.ed.gov/fulltext/EJ1258089.pdf#page=11) studied 50 ESL essays containing 23,108 words and 358 target grammar errors. The rubric generally excluded spelling, punctuation and word choice. Word flagged 18 errors and raised 13 false alarms. Grammarly flagged 106, including restricted suggestions, and raised four false alarms. That is **0.56 and 0.17 false alarms per 1,000 words**, respectively, calculated from the paper. On a separate set of 129 purpose-built sentences, detection rose from 5.0% to 14.7% for Word and from 29.6% to 48.8% for Grammarly. Both had zero false alarms across those 1,055 words. Short diagnostic sentences can overstate real-world coverage.
* [Näther, LREC 2020, §§4.3–5 and Table 1](https://aclanthology.org/2020.lrec-1.228.pdf#page=7) measured stability on 241 error-free English Wikipedia spelling controls with 6,362 words. Google through Docs achieved 97.51% sequence accuracy and Grammarly 75.10%. A sequence needed perfect word accuracy. Punctuation handling could change the result. This is a spelling and text-preservation test. There was no human judgment of harm for every change.

These measures answer different questions. **False discovery proportion** divides invalid flags by all flags. **Interruption frequency** counts adjudicated false alarms per 1,000 words of representative text. **Clean-sentence intervention rate** divides changed controls by all clean controls. Report all three where possible. If only corrected strings are available, the last measure misses underlines without proposed replacements.

## What latency and memory have papers actually demonstrated?

### Deployed application

[Liu et al., ACL System Demonstrations 2024, §§4–6 and Tables 1–2](https://aclanthology.org/2024.acl-demos.27.pdf#page=6) describe Google's **Gboard Proofread** for Pixel 8, a one-tap cloud operation on TPU v5. Source-based speculative decoding lowered median serving latency measured in TPU cycles from **314.4 to 190.6 ms**. The paper does not give a keyboard-to-display p95. On their internal evaluation, the M5 PaLM2-XS variant reached 85.56% on an LLM assessment of grammaticality and preservation of meaning, alongside 32.20% exact agreement. The two metrics reward different behaviors. Results apply to that Proofread experiment. Google Docs requires its own measurements.

### Research prototypes on constrained devices

| Study | Accuracy and resource evidence | Interpretation |
|---|---|---|
| [Ge, Chen and Wei, EMNLP 2022, §5.3, Tables 5, 6, 12 and Appendix A](https://aclanthology.org/2022.emnlp-main.741.pdf#page=8) | INT8 EdgeFormer, 2k vocabulary, ONNX Runtime, greedy, batch one. CoNLL-2014 M² F₀.₅ 50.8, 11 MB compressed, 42 MB peak memory. **Mean** per sentence 51 ms on two Xeon E-2288G cores and 98 ms on two Snapdragon 855 cores. | A useful paired CPU result. Separate pretrained EdgeLM variants score 52.0 (8k) and 52.7 (2k). Their scores cannot be paired with the Table 5 timings or attributed to Word. Peak model memory cannot establish whole-editor RSS. |
| [H. He, *TinyGEC*, May 2026, abstract](https://doi.org/10.1002/itl2.70287) | Reports BEA-2019 F₀.₅ 61.5 and 8.4 ms on a Cortex-M7 target with a multitask sparse model. | Abstract only. The split, latency statistic, workload and memory accounting could not be verified. Excluded from the desktop ranking. |
| [Xiong, *Internet Technology Letters*, February 2026, abstract](https://doi.org/10.1002/itl2.70240) | Reports a 3–7× latency improvement using a fixed-shape, low-rank editing stage and sparse consistency check on NPUs. | Abstract only. A relative speedup on an NPU cannot set a desktop CPU deadline. |
| [G. He, Research Square preprint, April 2026, Tables 1, 2, 4 and Figure 8](https://doi.org/10.21203/rs.3.rs-9167443/v1) | Reports 35 ms latency, 95 MB model size and 220 MB memory use for a hybrid mobile/cloud approach. | Custom 50,000-sentence split. The same paper describes 250–380 ms idle response time without enough detail to reconcile the timing boundaries. Excluded from local CPU comparisons. |

### Hosted GPU inference

[Sun et al., 2021, §4 and Table 5](https://arxiv.org/pdf/2106.04970#page=7) report CoNLL-2014 precision 71.0, recall 52.8 and F₀.₅ 66.4 for a BART-initialized 12-encoder, two-decoder system. Shallow aggressive decoding reused the source as a draft. The 9.6× speedup is relative to a Transformer-big beam-five baseline with batch one on a Tesla V100. It cannot be applied directly to a modern service's hourly bill.

[Staruch and Graliński, 1 December 2026 preprint, §§4.1–4.2 and Tables 1–3, 15](https://arxiv.org/pdf/2612.01605#page=5) tested greedy generation in vLLM on one A100 80 GB. They fine-tuned on 400 English Write & Improve 2024 documents and evaluated a custom 1,000-document sample drawn from the remaining training data and development split. Qwen3-8B scored 56.01 F₀.₅ and Gemma4-12B 59.39. The best English Qwen throughput gain was **5.78× at concurrency one** (90 to 517 output tokens/s, rounded) and **1.26× at 128** with a different configuration. The single-request configuration slowed down to 0.87× at 128. The headline 12.24× was for Ukrainian.

The deployment implication is to test at the intended concurrency. For each offered load, record completed paragraphs per billed GPU-hour and the corresponding end-to-end latency distribution, including waiting time. An operating point satisfies the cost target only if its sustained throughput clears the break-even rate *and* its p95 stays within the user-facing deadline. Peak benchmark throughput, median device time and end-to-end p95 cannot substitute for one another.
