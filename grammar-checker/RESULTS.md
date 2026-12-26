# How well do English grammar checkers work?

Measured on 26 December 2026. **We can compare several engines directly. Parity with the current Word, Google Docs and Grammarly editors remains an open question.** Those products have published evaluations, but we have no output from those builds on these same inputs. The [2026 research review](CURRENT.md) keeps those results separate.

[All scores and intervals](TABLES.md) · [100 examples with actual suggestions](EXAMPLES.md) · [Reproduction](bench/README.md) · [Versions, papers and licenses](RESEARCH.md)

The shared website sample shows why coverage and interruption rate need separate columns. Green counts exact repairs where the two annotators agree. Orange counts changes to sentences they both left alone. Some changes are helpful. Both bars use the same percentage scale.

![Paired comparison of agreed repairs and interventions in the common 2,000-sentence CWEB sample](results/cweb.svg)

## Which benchmarks are standard?

| Test | What another team could compare | Limits |
|---|---|---|
| CoNLL-2014 test, 1,312 sentences | Minimal essay corrections with M² F0.5. [Grammarly’s research code](https://github.com/grammarly/pillars-of-gec#evaluation) uses this dataset and scorer. | We use both original **noalt** annotations, a pinned Python 3 port and recovered token boundaries. Published scores on subsets or alternate references answer a different question. |
| JFLEG test, 747 sentences | Fluency with the authors’ GLEU script, 500 iterations and four references. [BEA 2026](https://aclanthology.org/2026.bea-1.60/) also reports GLEU. | A minimal repair can miss rewrites. The original source scores 40.47 here. The historical 40.54 reflects a different random sampler. |
| CWEB test, 6,845 sentences | ERRANT span detection and span correction on real websites. The full table gives combined F0.5, the [original paper’s](https://aclanthology.org/2020.emnlp-main.680/) mean across separate annotators, and generic and sponsored breakdowns. | All correction engines share a fixed 2,000-sentence sample. Nine configurations also cover the entire test. Compare like splits and scorer versions. |
| BEA-2019 test | A common W&I+LOCNESS benchmark with ERRANT. | Blind gold. We did not submit to [Codabench](https://www.codabench.org/competitions/10960/). No BEA test result is claimed here. |
| Technical, 100 original sentences | 50 exact corrections, 50 correct controls, each case visible in [the examples](EXAMPLES.md). | The checker was frozen before evaluation. These short authored examples intentionally oversample mistakes. |
| Writer, 120 original sentences | Narrow checks including agreement, spelling, repetition and acronyms. | Used during development. Treat this as a diagnostic only. |

We feed ordinary prose to each engine. For actionable suggestions we apply the top replacement at each non-overlapping location once. Full-text models supply their output directly. This tests the proposed repair a user could accept. It misses underlines without a replacement. **Detection** in the ERRANT tables means an exact source span recovered from that output. **Correction** also needs the right replacement. F0.5 favors precision over recall. A valid edit outside the references can lower precision. [Scoring details and independent CLI checks](bench/SCORING.md)

## What ran

| Engine | What the name means in this experiment |
|---|---|
| LibreOffice 26.8.4.1 | The Document Foundation's Linux build, fresh en-US profile. We invoked the real Hunspell and Lightproof services through UNO. Token boundaries and suggestion application belong to the harness. **LanguageTool was disabled by default.** LibreOffice can [connect to a LanguageTool server](https://help.libreoffice.org/latest/en-US/text/shared/optionen/languagetools.html). [Verified settings](baselines/OFFICE.md) |
| Hunspell 1.7.2 | Native spelling API with LibreOffice’s byte-identical US dictionary. It sees individual words and misses grammatical errors involving correctly spelled words. |
| Hunspell + LT 6.8 | Controlled combination. Hunspell replaces the Morfologik dictionary rule while LanguageTool retains its contextual checks. This measures a switch of dictionaries. |
| LanguageTool 6.8 and Dec 25 | Local open-source Java checker with its own dictionary. Both builds use default US rules without external n-grams or Premium. Dec 25 is the official [6.9-SNAPSHOT](bench/EXPERIMENTS.md) dated 25 December 2026. |
| Harper 2.13 | [Automattic’s Rust checker](https://github.com/Automattic/harper), available as an [extension for Zed and VS Code](https://writewithharper.com/docs/integrations) and through a language server in Neovim. Default US rules through harper-py 0.2.0. |
| Google MediaPipe 200M | November 2026 [Text Proofreader](CURRENT.md#reproducing-google-mediapipe-text-proofreader), MediaPipe 1.5.0. A 117.6 MB mixed INT4/INT8 on-device model on CPU. It can change style. Google Docs’ deployed weights are unknown. |
| GPT-6 Luna | Commercial OpenAI model via OpenRouter. One minimally invasive proofreading instruction, reasoning off, no demonstrations. [Prompt and cost](results/luna-usage.json) |
| Proofbird, OGrammar | Quantized BERT edit taggers. December Proofbird 2.5.2 uses a 0.75 threshold. November OGrammar 1.0 uses 0.70. Each uses one pass and local decoding guards, so the numbers apply to these wrappers. |
| Kotoshu CC | October grammar-en-cc v0.2.0, local decoder, four iterations and a 0.5 threshold. |
| RoBERTa INT8 | A research control with 5,001 edit labels, up to five passes and no confidence threshold. The weights restrict commercial use. |
| CoEdIT-large | Grammarly’s 770M research model, BF16 on a Community GPU. It predates the technical run and carries non-commercial terms. It provides no measurement of the Grammarly app. |
| Isolatte Desktop, Research, Review | Desktop combines Proofbird, filtered Harper and local rules. Research uses one RoBERTa pass at 0.75 plus filtering. Review runs both, giving priority to nearby Desktop edits. Research and Review use non-commercial weights. |
| Leave unchanged | A no-change control. Empty predictions receive precision 100 by convention and recall zero. |

## Results for editors

The [complete tables](TABLES.md) cover all 17 correction configurations including the no-change control. Below, **web** means all 6,845 CWEB test sentences, scored against combined references. **Changed** counts edits to 4,335 sentences both annotators left alone. **Agreed** counts exact repairs among 803 edits where both gave the same span, correction and category. The technical columns show exact repairs and changed controls, out of 50 each. GLEU and F0.5 use a 0–100 scale.

| Engine | M² F0.5 | GLEU | Web F0.5 | Agreed | Changed | Tech fixed | Tech changed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LibreOffice 26.8 | 17.69 | 47.69 | 3.40 | 57 | 1137 | 6 | 21 |
| Hunspell 1.7.2 | 18.16 | 47.55 | 2.97 | 47 | 1073 | 4 | 20 |
| Hunspell + LT 6.8 | 28.62 | 50.93 | 10.08 | 180 | 1209 | 25 | 20 |
| LanguageTool 6.8 | 30.68 | 51.15 | 16.68 | 182 | 696 | 29 | 7 |
| LanguageTool Dec 25 | 30.64 | 51.15 | 16.58 | 183 | 697 | 29 | 7 |
| Harper 2.13 | 23.43 | 48.96 | – | – | – | 18 | 15 |
| Google MediaPipe | 53.19 | 58.37 | – | – | – | 41 | 8 |
| GPT-6 Luna | 58.90 | 64.54 | 32.26 | 522 | 1172 | 49 | 0 |
| Isolatte Desktop | 29.35 | 48.56 | 24.81 | 86 | 99 | 31 | 1 |
| Isolatte Review | 57.07 | 55.62 | 34.48 | 229 | 424 | 40 | 1 |
| Isolatte Research | 58.35 | 54.75 | – | – | – | 34 | 1 |

Dashes indicate engines tested only on the common [2,000-sentence web sample](TABLES.md#common-cweb-sample). The [appendix](TABLES.md#full-cweb-test) also reports mean per-annotator F0.5 for comparison with the main CWEB paper.

Four differences matter for an editor.

* **A higher score can hide missed edits.** On the full web test, Review scored 34.48 versus Luna's 32.26. F0.5 rewards Review's higher precision (34.87 versus 28.72). Luna had almost twice the recall (63.64 versus 33.00), recovered 522 agreed edits to Review's 229, and changed 1,172 sentences both annotators left alone to Review's 424. Review also depends on non-commercial weights.
* **Precision versus coverage.** On CWEB, Desktop achieved 36.23 precision and 10.97 recall. LanguageTool's December build reached 15.65 and 21.74. Desktop fixed 8 of 15 agreed verb agreement errors and 14 of 39 spelling errors, but none of 297 agreed punctuation edits. The December build fixed 3, 30 and 29 respectively. Luna fixed 12 of 15, 31 of 39 and 170 of 297. The agreement count is too small to rank systems.
* **Different mistakes.** Desktop and LanguageTool 6.8 both fixed 18 technical errors. Desktop alone fixed 13 and LanguageTool alone fixed 11. Neither fixed the remaining eight. The apparent two-fix lead hides this disagreement. For example, [“was wrote”](EXAMPLES.md#tech-005) went to LanguageTool and [“depends of”](EXAMPLES.md#tech-037) went to Desktop. Luna’s only technical near miss was [a curly apostrophe](EXAMPLES.md#tech-099). A post-hoc check normalizing only apostrophes gives Luna 50/50.
* **Technical names.** In [the LLM case](EXAMPLES.md#tech-034), LibreOffice and the hybrid fixed the duplicated word and also replaced “LLM” with “LL”. Teaching the hybrid ChatGPT, slop and LLM increased its total exact repairs from 25 to 27 and reduced changes to controls from 20 to 19. Another unknown acronym, DITA, still caused a change. Only four technical inputs contain these terms. [Dictionary test](results/vocabulary.json)

### How often is a change harmful?

On real text, two reviewers can leave a genuine error untouched. They can also accept different punctuation and spelling conventions. We rechecked 20 changed examples per system on the common sample, hiding the engine names. One AI reviewer judged 91 distinct pairs. Of Luna's 20, the reviewer judged 14 optional, three useful repairs, three unclear and none clearly harmful. For Desktop, 11 of 20 appeared harmful. For LibreOffice, 18 of 20 appeared harmful, often involving names or acronyms.

These fractions apply only to sampled **changes**. An engine that rarely intervenes has fewer opportunities to cause damage. The sample is small, and a single AI reviewer can be biased. No human panel has independently validated these labels. Treat them as examples of failure modes. [Audit design](bench/EXPERIMENTS.md#audit-of-changes-to-unedited-inputs) · [Counts](TABLES.md#qualitative-review-of-changes)

## Decision models

A typed decision model answers a supplied question. Here every model saw the same source sentence and two possible judgments. A yes probability of at least 0.5 flags the sentence. No candidate, correction, ID or reference is shown to the model. This measures whether the text needs attention. The test does not locate the problem or produce the replacement.

| Model | Tech flagged / 50 | Controls / 50 | Web flagged / 279 | Unedited / 1,249 | Web balanced accuracy | Web AUROC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TypeSafe Jev 1.16 | 48 | 0 | 172 | 93 | 77.10 | 86.47 |
| Kev 1.0 4B | 26 | 0 | 54 | 13 | 59.16 | 75.96 |
| Kev 1.0 0.8B | 1 | 0 | 0 | 3 | 49.88 | 56.38 |
| Bekko System One v0 17M | 3 | 4 | 22 | 71 | 51.10 | 53.41 |

With the same question and threshold, Jev flagged 48 technical errors, Kev 4B flagged 26 and Kev 0.8B flagged one. All three left the 50 technical controls alone. That pattern changed on real websites, where Jev flagged 93 sentences that both annotators left alone.

The web sample omits 472 mixed judgments from binary scores. Balanced accuracy averages sensitivity and specificity. AUROC measures how well probabilities rank the two classes across thresholds. Both use a 0–100 scale. On the same inputs, Luna changed 235 of 279 unanimously edited sentences and 321 of 1,249 unchanged ones. A string change can be at the wrong location.

[Jev](bench/JEV.md) charged USD 0.030884 for 4,279 decisions through OpenRouter at its December introductory rate. HTTP latency was 149 ms median and 229 ms p95 with ten workers. [Kev](bench/KEV.md) ran in batches on a GPU. [Bekko](bench/EXPERIMENTS.md#decision-model) used its 29 MB ONNX export on CPU. [All decision scores](TABLES.md#decision-models)

## GPT-6 Luna per paragraph

**USD 0.00008235 per paragraph on average**, or USD 0.08235 per thousand, with 112 words on average. For 245 real paragraphs across 50 CoNLL essays, provider charges totaled USD 0.0201752. There were 44,447 input tokens including repeated instructions and 31,461 output tokens. The cost p95 was USD 0.0001564. HTTP round trips were **1.055 seconds median and 1.863 seconds p95** with one request at a time. This is slow for per-keystroke feedback.

Sending the same text as 1,305 separate sentences cost USD 0.0282516. Whole paragraphs were 28.59% cheaper. The joined sentence predictions scored 43.98 versus 42.11 for whole paragraphs on the same local token-edit F0.5. Whole paragraphs had higher recall and lower precision. This is an internal comparison of context, separate from the M² leaderboard metric. [Length bands and timings](TABLES.md#gpt-6-luna-cost) · [Protocol](bench/EXPERIMENTS.md#paragraph-pairs)

## Latency and cost

The [isolated CPU run](TABLES.md#local-latency) used one engine at a time on the same AMD EPYC 9V74 host with four CPU equivalents and 16 GiB RAM. On 100 complete short technical sentences, warm p95 was 24.8 ms for the December LanguageTool snapshot, 29.1 ms for Desktop, 60.3 ms for Review and 280.5 ms for MediaPipe. The packaged Desktop worker measured 24.5 ms p95 on a separate [499-keystroke replay](results/linux-latency.json) before the UI delay. The editor adds a 75 ms debounce and waits on incomplete final words. User-visible time also includes layout and rendering.

**Estimated external spend across both benchmark rounds was about USD 0.30.** OpenRouter reported USD 0.2129574 for [9,369 Luna calls](results/luna-usage.json) plus USD 0.0000112 for a separate probe and USD 0.030884217 for [4,279 Jev decisions](results/jev-usage.json). Community GPU time adds roughly USD 0.051 at advertised hourly rates, including startup and teardown. CoEdIT used an RTX A4500 for 342 seconds at USD 0.19/hour. [The two Kev attempts](bench/KEV.md#run-record) include a failed CUDA startup. All three pods were terminated and verified absent. This is a prorated estimate, subject to billing granularity and storage charges.

## What the evidence supports

Low latency on CPU is feasible. A generally dependable automatic repair still needs stronger coverage on natural prose. The [Microsoft Zero-COGS article](https://www.microsoft.com/en-us/research/blog/achieving-zero-cogs-with-microsoft-editor-neural-grammar-checker/) describes the path to on-device inference, including example targets of 100 ms and 50 MB RAM. It supplies no contemporary Word result for the tests above.

For a commercial parity claim, the missing measurement is a blinded comparison on the same fresh, licensed documents in the actual products. Collect both underlines and proposed fixes, lock locale and dictionary settings, then independently adjudicate plausible alternatives and changes to meaning. The [import workflow](bench/README.md#current-product-comparison) supports that comparison. This benchmark update leaves the checker and editor unchanged.
