# Precision and recall in English proofreading

Isolatte research · Experiment 2 · 26 December 2026 · API inference

## Question

Can a committee of inexpensive proofreaders catch more errors without recommending more unnecessary changes? We compare prompts, model families, adjudication, agreement voting and a trained edit filter. Latency was excluded from model selection. We retain negative controls and report false interventions even for our most accurate systems.

## Development experiment

We drew 80 sentences with at least one agreed edit and 100 controls from CWEB-G development data. Another 70 CTSEG grammar items contribute one erroneous and one corrected example each. This set contains 320 distinct texts. To keep the denominator fixed, we score exact token changes against the first reference throughout. Precision is the share of proposed changes that match. Recall is the share of reference changes recovered. A second valid wording can count against both. A touched control counts once, regardless of edit count.

*Table 1 · dev · Development scores in percent and corrected controls changed*

| System | P | R | F1 | F₀.₅ | Changed / 170 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flash v1 | 45.86 | 67.69 | 54.67 | 49.02 | 58 |
| Review v1 | 44.48 | 66.81 | 53.4 | 47.66 | 46 |
| Flash general | 47.78 | 65.94 | 55.41 | 50.57 | 49 |
| Flash strict | 72.85 | 48.03 | 57.89 | 66.03 | 13 |
| Flash broad | 32.02 | 63.76 | 42.63 | 35.56 | 91 |
| Gemma | 40.1 | 69.0 | 50.72 | 43.77 | 54 |
| Qwen4 | 28.87 | 61.14 | 39.22 | 32.27 | 100 |
| Glimmer | 55.98 | 63.32 | 59.43 | 57.31 | 22 |
| Judge | 56.27 | 64.63 | 60.16 | 57.77 | 30 |
| Flash panel | 45.07 | 65.94 | 53.55 | 48.12 | 50 |
| Glimmer panel | 46.39 | 67.25 | 54.9 | 49.45 | 42 |

Flash v1 and Review v1 reproduce the previous prompts. Flash general separates academic register from ordinary usage. The strict prompt makes defensible language a reason to abstain. Broad requests exhaustive proofreading. We also sent the general prompt to Gemma 4 31B IT, Qwen4 35B A3B and Muse Glimmer 1.5. Qwen uses three billion active parameters. We stopped it after development because it changed 100 of 170 controls. Glimmer required reasoning, so we used low effort. The other routes used disabled reasoning. All used temperature zero.

---

## 1. From complete drafts to local edits

### Which agreement counts?

We first request five separate drafts. Three use DeepSeek V4.1 Flash 1214 with different instructions. Gemma and Glimmer provide two more. Shared weights make the three Flash outputs correlated. We treat their agreement as a feature. We compare exact source offsets and replacement strings. Votes resolve overlapping proposals in descending order of support, keeping proposal order on ties.

Judge asks Flash to reconcile four drafts, excluding Glimmer. Flash panel and Glimmer panel use a more thorough instruction with all five drafts. All receive the original and deduplicated drafts, never answers or benchmark metadata. The previous Review v1 uses a Flash draft and dictionary hints.

### A fitted decision on each edit

The filter processes all five initial drafts plus both five-draft adjudications. It fits ridge logistic regression to 673 candidates. Features encode which systems proposed an edit, consensus, punctuation, length, word classes and position. A positive label requires the edit’s entire token change to agree with the first reference. The model learns no word list or prompt examples.

Five-fold development predictions keep the two sides of each grammar item together. We tested thresholds from 0.15 to 0.85 in steps of 0.05. Balanced maximizes F1 at 0.20. Precise maximizes F₀.₅ at 0.50. We then refit once on development data. Their development F1 scores of 63.87 and 60.54 are estimates used for selection. [Coefficients and threshold sweep](results/tour-gate.json)

### Longer passages and a final iteration

Publish and Revise operate on inputs with at least 45 whitespace-delimited words and two sentence punctuation marks. Publish requests formal copyediting where appropriate. Revise lets Flash reconcile Publish, broad, general and Gemma drafts. Short inputs use Balanced. These variants test the value of more context and stronger editing instructions.

We introduced Coverage after seeing the aggregate paper and first web results. It uses 0.15 on short inputs and requires three of the seven drafts on longer inputs. This last change is exploratory on those sets. The second web draw was reserved for confirmation. None of the systems was trained on the two papers’ answer keys. Prior model exposure to public tests is unknown.

---

## 2. Two published comparisons

*Table 2 · replay · Sahu first suggestion, web interruptions and Deckert academic targets*

| System | S / 500 | S P | Web / 500 | D / 300 | D P | D R | D det F₀.₅ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flash v1 | 306 | 71.33 | 200 | 197 | 88.34 | 65.67 | 0.879 |
| Review v1 | 306 | 71.0 | 183 | 222 | 80.73 | 74.0 | 0.898 |
| Flash general | 309 | 71.2 | 183 | 190 | 86.76 | 63.33 | 0.893 |
| Flash strict | 288 | 78.26 | 44 | 95 | 97.94 | 31.67 | 0.704 |
| Flash broad | 293 | 61.68 | 342 | 222 | 77.35 | 74.0 | 0.915 |
| Gemma | 295 | 68.93 | 233 | 219 | 69.09 | 73.0 | 0.894 |
| Glimmer | 275 | 68.75 | 84 | 178 | 65.93 | 59.33 | 0.885 |
| Judge | 304 | 72.9 | 119 | 207 | 79.01 | 69.0 | 0.917 |
| Flash panel | 309 | 70.23 | 202 | 219 | 73.74 | 73.0 | 0.914 |
| Glimmer panel | 305 | 68.85 | 179 | 221 | 73.18 | 73.67 | 0.907 |
| 2 votes | 308 | 70.32 | 212 | 225 | 80.94 | 75.0 | 0.911 |
| 3 votes | 298 | 75.63 | 131 | 189 | 92.2 | 63.0 | 0.892 |
| 4 votes | 278 | 81.05 | 54 | 153 | 95.62 | 51.0 | 0.84 |
| 5 votes | 247 | 89.17 | 21 | 79 | 100.0 | 26.33 | 0.64 |
| Balanced | 299 | 74.56 | 101 | 183 | 87.56 | 61.0 | 0.88 |
| Precise | 271 | 83.38 | 40 | 79 | 88.76 | 26.33 | 0.676 |
| Publish | 299 | 74.56 | 101 | 222 | 73.51 | 74.0 | 0.87 |
| Revise | 299 | 74.56 | 101 | 224 | 72.49 | 74.67 | 0.906 |
| Coverage | 301 | 71.33 | 129 | 223 | 78.25 | 74.33 | 0.914 |

**S** counts whole sentences matching an accepted answer after the first visible change. S P divides by attempted changes on Sahu alone. The paper has no negative set. The web column separately counts visible changes on 500 unchanged CWEB controls. **D** counts exact repairs at marked spans. D precision divides repairs by the number of touched targets plus extra edits, and D recall divides by 300. A wrong attempt at the right location earns detection credit only. Detection F₀.₅ averages the six document scores.

[Sahu et al. (2020)](Sahu.md) reported 222/500 for Grammarly. Flash general reached 309 and Balanced 299. [Deckert (2026)](Deckert.md) credited DeepL Write with 76% suitable corrections including adequate deletions. The best exact result here is 225/300 (75%). The human and automated criteria differ. The high detection scores near the reported GPT-5 result of 0.91 do not establish superiority. Just three distinct academic texts underlie both spelling variants. None of these comparisons measures current commercial builds.

---

## 3. Transfer to web writing

*Table 3 · web · Exact edit percentages on disjoint draws A and B*

| System | A P | A R | A F1 | B P | B R | B F1 | B F₀.₅ | B clean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Flash v1 | 45.27 | 63.19 | 52.75 | 42.02 | 57.21 | 48.45 | 44.38 | 101 |
| Review v1 | 45.05 | 63.19 | 52.6 | 39.26 | 56.32 | 46.27 | 41.79 | 87 |
| Flash general | 47.67 | 61.57 | 53.74 | 44.67 | 57.65 | 50.34 | 46.78 | 88 |
| Flash strict | 71.97 | 39.81 | 51.27 | 74.9 | 39.69 | 51.88 | 63.61 | 18 |
| Flash broad | 29.43 | 60.42 | 39.58 | 27.47 | 57.43 | 37.16 | 30.67 | 161 |
| Gemma | 35.61 | 66.44 | 46.37 | 32.37 | 59.87 | 42.02 | 35.65 | 115 |
| Glimmer | 54.58 | 59.26 | 56.83 | 50.0 | 51.44 | 50.71 | 50.28 | 32 |
| Judge | 52.5 | 60.88 | 56.38 | 47.51 | 54.99 | 50.98 | 48.84 | 53 |
| Flash panel | 42.86 | 63.89 | 51.3 | 39.09 | 58.76 | 46.94 | 41.89 | 91 |
| Glimmer panel | 40.95 | 65.97 | 50.53 | 37.45 | 59.2 | 45.88 | 40.42 | 93 |
| 2 votes | 43.09 | 67.82 | 52.7 | 38.89 | 60.53 | 47.35 | 41.88 | 100 |
| 3 votes | 56.89 | 59.26 | 58.05 | 52.16 | 56.1 | 54.06 | 52.91 | 67 |
| 4 votes | 71.62 | 49.07 | 58.24 | 70.28 | 44.57 | 54.55 | 63.01 | 20 |
| 5 votes | 86.33 | 27.78 | 42.03 | 85.71 | 29.27 | 43.64 | 61.86 | 5 |
| Balanced | 61.26 | 62.96 | 62.1 | 58.89 | 56.54 | 57.69 | 58.41 | 48 |
| Precise | 79.75 | 44.68 | 57.27 | 79.19 | 38.8 | 52.08 | 65.54 | 9 |
| Publish | 58.86 | 62.27 | 60.52 | 58.62 | 56.54 | 57.56 | 58.19 | 48 |
| Revise | 60.0 | 62.5 | 61.22 | 58.62 | 56.54 | 57.56 | 58.19 | 48 |
| Coverage | 57.32 | 65.28 | 61.04 | 51.98 | 58.31 | 54.96 | 53.13 | 62 |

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
