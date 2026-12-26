# Paired comparisons on real websites

Full CWEB test, 6,845 sentences. All systems saw the same text. Editor and Web refer to the Isolatte research profiles. LT + safeguards is a post hoc comparison with the same Editor client over LanguageTool Dec 25 with its general spelling rule disabled. **Repair** counts exact matches to 803 edits for which both annotators agreed on the span, replacement and category. The proposed category can differ. This is recall on a subset of edits. It omits extra changes and incomplete agreements. Use it alongside [overall ERRANT precision and recall](PAPER.md).

**Interruption** counts any string change to one of the 4,335 sentences both annotators left intact, once per sentence. The denominator is 74,735 words in these controls, split on whitespace. The rate measures how often a writer might encounter a change. Some changes are helpful or optional. A checker may also flag text without offering a replacement. These data cannot establish the true false alarm rate.

| System | Repaired | Repair % [95% CI] | Changed controls | Changes per 1,000 control words [95% CI] |
|---|---:|---:|---:|---:|
| Editor | 195 | 24.28 [21.18, 27.46] | 204 | 2.73 [2.37, 3.10] |
| Web | 191 | 23.79 [20.71, 26.94] | 198 | 2.65 [2.29, 3.02] |
| LanguageTool Dec 25 | 183 | 22.79 [19.73, 25.97] | 697 | 9.33 [8.71, 9.96] |
| LT + safeguards | 134 | 16.69 [14.01, 19.46] | 188 | 2.52 [2.17, 2.87] |
| LibreOffice 26.8 | 57 | 7.10 [5.39, 8.94] | 1,137 | 15.21 [14.47, 15.95] |
| Hunspell + LT 6.8 | 180 | 22.42 [19.46, 25.48] | 1,209 | 16.18 [15.42, 16.94] |
| Desktop v1 | 86 | 10.71 [8.53, 12.98] | 99 | 1.32 [1.07, 1.59] |

## Matched differences

Every difference is first system minus second. Positive repair differences and negative interruption differences favor the first. The two p columns are adjusted for all comparisons in this table. Brackets give unadjusted paired 95% intervals. A wide interval spanning zero leaves the direction uncertain. With few discordant cases the percentile interval can be misleadingly narrow. Use the adjusted exact test for evidence of a difference.

| First vs second | Repairs only by first / second | Repair difference, points | p | Difference per 1,000 control words | p |
|---|---:|---:|---:|---:|---:|
| Editor vs Web | 4 / 0 | +0.50 [0.12, 1.04] | 0.875 | +0.08 [0.01, 0.16] | 0.562 |
| Editor vs LanguageTool Dec 25 | 126 / 114 | +1.49 [-2.60, 5.45] | 1.000 | -6.60 [-7.32, -5.89] | <0.001 |
| Editor vs LT + safeguards | 136 / 75 | +7.60 [3.82, 11.30] | <0.001 | +0.21 [-0.27, 0.71] | 1.000 |
| Editor vs LibreOffice 26.8 | 168 / 30 | +17.19 [13.83, 20.49] | <0.001 | -12.48 [-13.31, -11.65] | <0.001 |
| Editor vs Hunspell + LT 6.8 | 124 / 109 | +1.87 [-2.08, 5.70] | 1.000 | -13.45 [-14.28, -12.61] | <0.001 |
| Editor vs Desktop v1 | 154 / 45 | +13.57 [10.04, 17.05] | <0.001 | +1.40 [0.98, 1.84] | <0.001 |
| Web vs LanguageTool Dec 25 | 125 / 117 | +1.00 [-3.10, 4.96] | 1.000 | -6.68 [-7.40, -5.96] | <0.001 |
| Web vs LT + safeguards | 136 / 79 | +7.10 [3.27, 10.86] | 0.002 | +0.13 [-0.35, 0.63] | 1.000 |
| Web vs LibreOffice 26.8 | 168 / 34 | +16.69 [13.28, 20.02] | <0.001 | -12.56 [-13.40, -11.74] | <0.001 |
| Web vs Hunspell + LT 6.8 | 124 / 113 | +1.37 [-2.60, 5.26] | 1.000 | -13.53 [-14.36, -12.69] | <0.001 |
| Web vs Desktop v1 | 152 / 47 | +13.08 [9.52, 16.56] | <0.001 | +1.32 [0.89, 1.77] | <0.001 |

Editor and Web differed on just 4 agreed repairs and 8 control sentences. The unadjusted exact p values were 0.125 and 0.070. This sample provides weak evidence for choosing between those profiles.

Editor and LanguageTool shared 69 exact repairs. Editor alone recovered 126, and LanguageTool alone recovered 114. Together they missed 494. The union is a diagnostic upper bound for selection from these exact candidates. It assumes perfect selection and ignores conflicting or harmful edits.

## Inference and reproduction

The [authors shuffled the sentences before release](https://aclanthology.org/2020.emnlp-main.680.pdf#page=3). The release has no document IDs. Identical sources after NFKC, whitespace collapse and case folding form 6,797 clusters. Each of 20,000 bootstrap draws samples this many clusters with replacement. All systems use the same draw and both denominators are recomputed. Intervals use the 2.5th and 97.5th percentiles. Dependence between distinct sentences from the same site could make them too narrow.

For each endpoint the exact two-sided test swaps system labels within each independent cluster under exchangeability. It counts sign assignments whose absolute summed difference is at least the observed one. Denominators are shared and fixed in each swap. Holm adjustment covers 22 tests. It cannot remove selection bias from inspecting earlier benchmark results. Treat the comparisons as exploratory.

Prepare the [study predictions](README.md) and [full office controls](../bench/EXPERIMENTS.md) locally. From `grammar-checker/`, run `OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 .cache/scoring/bin/python -m study.paired_web`. The script reads `.cache/study-{web,lt-inline}.jsonl`, `.cache/{lt-dec,lightproof,hunspell-lt,desktop}-full.jsonl` and, when present, `.cache/editor-full.jsonl`. Obtain that file by keeping the original lines with IDs starting with `cweb-` from `.cache/study-editor.jsonl`. Without Editor it recomputes the smaller Web-only comparison family. Use `python -m study.paired_web --render-only` for this appendix from [aggregate data](results/paired-web.json).
