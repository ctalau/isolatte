# Editing Python library documentation

**A held-out technical diagnostic.** Starting from [Python 3.15.3 HTML documentation](https://www.python.org/ftp/python/doc/3.15.3/python-3.15.3-docs-html.zip), we extracted short library paragraphs. We selected 360 originals from 108 HTML pages and created one mutation of each. We separately sampled 300 unmodified controls from 73 disjoint pages reserved by a hash of the filename. The [sampling procedure](EditorData.md) caps repeated source words and pages, masks code and emphasis for mutation and limits eligible originals to 9–32 whitespace-delimited words. Each engine saw the same 1,020 independent requests in opaque ID order without pair labels. No personalized dictionary was supplied.

Editor applies [Isolatte’s postprocessing](../checker/inline.py) to the same GPU Web outputs used below. Both Editor and LT + safeguards protect spans, check acronym agreement and repeated function words, and allow Hunspell to undo adjacent letter transpositions. LT + safeguards uses the 25 December 2026 LanguageTool snapshot with its `MORFOLOGIK_RULE_EN_US` dictionary rule disabled. We added this comparison **post hoc**, after seeing baseline results on the diagnostic. Each row is already one unit. This bypasses live sentence segmentation, per-keystroke state and Editor’s whole-sentence cache. Its spelling fallback can reuse a per-word cache. [Engine settings](../RESULTS.md#what-ran) distinguish LibreOffice’s own English services from the separate Hunspell and LanguageTool combination.

## Did the error disappear without disturbing the original?

**Exact** counts mutated inputs restored to the entire original string. **Joint** additionally requires preserving the corresponding unmodified input. The first four count columns each use 360 opportunities. A change to a mutated input can miss the intended error. Extra edits to another part of the sentence can invalidate an otherwise good repair. A [companion analysis](results/target-edits.json) also credits the target token edit when accompanied by other changes.

The last two columns measure interventions on the 300 controls from separate pages (5,266 words). A changed sentence counts once regardless of how many edits it contains. The paired originals contain 6,853 words. We do not classify all changes to published text as mistakes.

| System | Mutated changed | Exact | Joint | Originals changed | Untouched changed | Per 1,000 untouched words |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Editor | 265 | 240 | 234 | 27 | 12 | 2.28 |
| Web (GPU) | 187 | 164 | 159 | 27 | 12 | 2.28 |
| LanguageTool Dec 25 | 305 | 143 | 142 | 153 | 143 | 27.16 |
| LT + safeguards | 258 | 230 | 229 | 19 | 14 | 2.66 |
| Hunspell + LT 6.8 | 326 | 93 | 92 | 230 | 198 | 37.60 |
| LibreOffice 26.8 | 280 | 54 | 54 | 224 | 195 | 37.03 |
| Harper 2.13 | 285 | 93 | 93 | 182 | 167 | 31.71 |
| Desktop v1 | 287 | 248 | 248 | 27 | 25 | 4.75 |

### Breakdown by mutation

Every cell shows **exact repairs / joint successes / originals changed**, each out of 60. Smaller values are better in the third position. Untouched controls have no assigned mutation category.

| System | Agreement | Modal | Infinitive | Article | Spelling | Repetition |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Editor | 55 / 55 / 5 | 24 / 22 / 5 | 36 / 33 / 7 | 44 / 44 / 0 | 44 / 43 / 4 | 37 / 37 / 6 |
| Web (GPU) | 55 / 55 / 5 | 24 / 22 / 5 | 36 / 33 / 7 | 44 / 44 / 0 | 4 / 4 / 4 | 1 / 1 / 6 |
| LanguageTool Dec 25 | 28 / 28 / 19 | 11 / 11 / 28 | 11 / 11 / 24 | 38 / 38 / 22 | 26 / 25 / 30 | 29 / 29 / 30 |
| LT + safeguards | 41 / 41 / 1 | 24 / 24 / 2 | 12 / 12 / 4 | 55 / 55 / 5 | 41 / 40 / 5 | 57 / 57 / 2 |
| Hunspell + LT 6.8 | 19 / 19 / 32 | 10 / 10 / 39 | 5 / 5 / 40 | 25 / 25 / 35 | 18 / 17 / 41 | 16 / 16 / 43 |
| LibreOffice 26.8 | 0 / 0 / 31 | 0 / 0 / 39 | 0 / 0 / 39 | 28 / 28 / 32 | 20 / 20 / 38 | 6 / 6 / 45 |
| Harper 2.13 | 15 / 15 / 26 | 0 / 0 / 27 | 7 / 7 / 30 | 34 / 34 / 23 | 16 / 16 / 37 | 21 / 21 / 39 |
| Desktop v1 | 55 / 55 / 4 | 24 / 24 / 4 | 30 / 30 / 8 | 57 / 57 / 3 | 41 / 41 / 3 | 41 / 41 / 5 |

Compared with Web alone, Editor’s net change in exact recoveries was **+40** for spelling, **+36** for repetition and **0** across the other four categories combined. The overall gain depends on the prevalence of each error in a user’s writing.

Agreement changes verb number. Modal and infinitive edits inflect a verb after a modal or *to*. Article edits interchange *a* and *an*. Spelling uses a finite list of common typos. Repetition duplicates a short word. Each category has the same sample size by design. These templates oversample local, reversible errors and omit most punctuation, word-choice and discourse errors. The test probes transfer to technical sentences. A published sentence can already be flawed and an automated mutation can be ambiguous. No independent panel adjudicated alternatives. Public documentation may have occurred in pretraining.

## Paired differences from LanguageTool’s December snapshot

Each value is a difference in percentage points with a 95% percentile interval. Higher is better for exact and joint success. Lower is better for the last two columns.

| System minus LT | Exact | Joint | Originals changed | Untouched changed |
| --- | ---: | ---: | ---: | ---: |
| Editor | +26.9 [19.9, 34.0] | +25.6 [18.5, 32.6] | -35.0 [-40.0, -29.7] | -43.7 [-51.2, -36.1] |
| Web (GPU) | +5.8 [-0.8, 12.2] | +4.7 [-1.8, 11.2] | -35.0 [-40.0, -29.7] | -43.7 [-51.2, -36.1] |
| LT + safeguards | +24.2 [19.2, 29.0] | +24.2 [19.2, 29.0] | -37.2 [-42.0, -32.3] | -43.0 [-50.0, -36.2] |
| Hunspell + LT 6.8 | -13.9 [-19.1, -9.2] | -13.9 [-19.1, -9.2] | +21.4 [16.0, 27.4] | +18.3 [12.8, 24.1] |
| LibreOffice 26.8 | -24.7 [-30.1, -19.6] | -24.4 [-29.9, -19.3] | +19.7 [14.3, 26.0] | +17.3 [11.4, 23.5] |
| Harper 2.13 | -13.9 [-18.0, -10.0] | -13.6 [-17.7, -9.8] | +8.1 [3.7, 12.8] | +8.0 [1.1, 14.9] |
| Desktop v1 | +29.2 [23.1, 35.1] | +29.4 [23.4, 35.4] | -35.0 [-40.4, -29.3] | -39.3 [-46.6, -32.1] |

Against **LT + safeguards**, Editor’s differences in points were +2.8 [-2.4, 8.1] for exact recovery, +1.4 [-3.9, 7.0] for joint success, +2.2 [-1.3, 5.7] for changed originals and -0.7 [-3.9, 2.7] for changed independent controls. Against **Desktop v1**, Editor’s differences were -2.2 [-6.8, 2.5] for exact recovery, -3.9 [-8.4, 0.7] for joint success, +0.0 [-4.0, 3.8] for changed originals and -4.3 [-8.1, -0.7] for changed independent controls. Both comparisons are exploratory.

We resampled source pages with replacement 20,000 times, separately within the two disjoint pools. Every draw keeps both sides of each pair together and uses the same page counts across engines. For each draw we recompute rates per category and average the six rates equally. For the independent controls the denominator is the number of resampled controls. The intervals reflect page sampling under this design. They are unadjusted for multiple comparisons, cannot capture label uncertainty and can collapse at a ceiling. Category-level intervals and prediction digests are in the [aggregate report](results/editor-holdout.json).

## Warm requests and memory

| System | p50 ms | p95 ms | p99 ms | Process peak RSS, MiB | Peak torch allocation, MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Web (GPU) | 18.49 | 19.21 | 20.07 | 3646.0 | 2192.6 |
| LanguageTool Dec 25 | 7.73 | 67.39 | 138.99 | 666.0 | — |
| LT + safeguards | 7.07 | 41.24 | 66.45 | 550.1 | — |
| Hunspell + LT 6.8 | 35.66 | 120.93 | 177.26 | 621.8 | — |
| LibreOffice 26.8 | 30.58 | 136.34 | 202.38 | — | — |
| Harper 2.13 | 5.50 | 27.55 | 51.12 | 332.7 | — |
| Desktop v1 | 27.50 | 54.70 | 72.47 | 506.2 | — |

The [timing harness](editor_eval.py) warms up ten times and times one call per input, batch size one. Quantiles use nearest ranks. File I/O, network, startup and UI delay fall outside the timer. Two CPU runs could execute concurrently, so these one-pass measurements include possible contention. Peak RSS covers the calling process, including its loaded dependencies. We omit LibreOffice’s RSS because the process figure excludes the external office worker. Web ran on NVIDIA GeForce RTX 3090 with PyTorch 2.6.0+cu124. Its GPU figure covers peak allocated tensor memory. Driver and reserved memory can add overhead. Editor was composed offline. Its complete latency and memory were not measured on this set.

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
