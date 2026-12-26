# Standard GEC metrics

The project uses the [official CoNLL-2014 annotations and MaxMatch port](data/README.md#conll-2014-maxmatch),
the JFLEG authors' GLEU script and the ERRANT package for CWEB. Each scorer
asks a different question. Use GLEU to compare overall fluency, M² to compare
minimal corrections on learner essays, and ERRANT alongside the rate of changes to
sentences both annotators left alone to assess editing on real websites. Scores in the JSON summaries
are fractions. Multiply by 100 for conventional benchmark points.

## Reproduce the scores

Work from `grammar-checker/`. First produce the predictions with the
[engine runner](README.md) or supply a JSONL file with one `id` and
`corrected` string per input. The scorer checks ID coverage and rejects
duplicates. It reads no model weights from the checker. The isolated scoring
environment uses Python 3.12 and these package versions.

```sh
python bench/data/fetch.py
uv venv --python 3.12 .cache/scoring
uv pip install --python .cache/scoring/bin/python \
    numpy==2.3.5 scipy==1.16.3 nltk==3.9.2 errant==3.0.2 rapidfuzz==4.0.1 spacy==3.8.11 \
    https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
.cache/scoring/bin/python -m bench.standard noop desktop
.cache/scoring/bin/python -m unittest discover -s tests -p test_standard.py
```

By default `bench.standard NAME` reads `.cache/NAME.jsonl` and saves
`results/standard-NAME.json`. Additional names each get their own file. Use
`--predictions PATH` for one custom input. Restrict scoring to JFLEG or the
CWEB sample with `--corpus jfleg` or `--corpus cweb`. Partial updates preserve
the other score only when the prediction file digest matches. The initial
run downloads the pinned scorer and annotations, verifying SHA-256 before use.
The hypothesis text stays local. Keep the downloaded research corpora and
all individual predictions out of releases. See the [license notes](data/README.md).

## JFLEG test GLEU

Use `jfleg.gleu`. The unmodified [JFLEG evaluation script](https://github.com/keisks/jfleg/blob/ee06ff806a208aba815ac45313f4e750a48330a5/eval/gleu.py)
scores all 747 sentences against `test.ref0` through `test.ref3` in that order.
It aggregates 1–4 gram counts over the corpus, penalizing retained source
errors, and averages 500 iterations. Iteration `j` uses Python's
`random.seed(j * 101)` and selects one reference per sentence.
`iteration_sd` measures variation over those reference draws. It cannot
establish statistical significance between engines.

The original, tokenized source and references go straight to the scorer.
The engines receive detokenized prose. For predicted text, we align whitespace
chunks against the input, restore original token boundaries where the chunk
survived and run NLTK's Treebank tokenizer on the changed regions. All 747
unchanged inputs recover their exact token sequences. In a separate check
using each human reference as the hypothetical output, 2,979 of 2,988
sequences matched their original tokens. Ambiguous punctuation can affect
the remaining cases. Gold annotations never guide system tokenization.

On CPython 3.12.14 the unmodified script with the original source as the
hypothesis gives 40.474 GLEU. This matches the end-to-end no-op run.
The [historical table](https://github.com/keisks/jfleg/tree/ee06ff806a208aba815ac45313f4e750a48330a5)
gives 40.54. A diagnostic changing only the reference draw to the legacy
`int(random.random() * 4)` produced 40.543, which rounds to the historical
number. All reported systems use the same unmodified Python 3 scorer.

## CWEB test ERRANT

By default `cweb.correction` scores the fixed 2,000-sentence [sample](data/README.md).
Keep this result separate from the complete test split described below. The
reference files are the [authors' two-annotator M2 files](https://github.com/SimonHFL/CWEB/tree/08d1da0ff2b78885b1f060b4fa11460a98eb9218/data/m2).
Process generic websites in original line order, then sponsored websites in
original line order. The order matters because the scorer picks the best
annotator for each sentence using cumulative counts.

We keep the original M2 source tokenization and run the spaCy English tokenizer
only over changed regions in predictions. All 6,845 original sources recover
their exact released tokens. The release used spaCy 1.9, so newly tokenized
edits can still differ. Whitespace-only changes that disappear during
tokenization are counted separately in the main runner's sentence metrics.

[ERRANT 3.0.2](https://github.com/chrisjbryant/errant) parses the pretokenized
original and hypothesis, aligns with the default linguistically enhanced
distance, applies rule-based merging and classifies edits. Unchanged rows
receive an explicit noop. The scorer calls the package's `compare_m2`
functions with beta 0.5. We report four views.

* `correction` requires the exact source token span and replacement, using
  the combined references. This is the usual ERRANT span correction score.
* `detection` requires only the exact span. These spans come from comparing
  output text with input text. They may differ from underlines shown in an app.
* `individual` scores each reference separately. `mean_individual_f05`
  gives the arithmetic mean of their F0.5 values. [Flachs et al.](https://aclanthology.org/2020.emnlp-main.680/)
  distinguish this stricter protocol in the paper from the combined scores
  in Appendix B.
* `generic` and `sponsored` give separate multi-reference correction scores,
  each starting from zero cumulative counts.

For an independent check, we ran the stock `errant_parallel` CLI over all
2,000 desktop predictions. Its M2 hypotheses matched the adapter byte for byte.
The stock `errant_compare` and `errant_compare -ds` commands agreed with the
adapter on the complete sample, including 39/60/325 TP/FP/FN for correction
and 46/53/328 for detection. Direct no-op scoring yields no proposed edits,
zero recall and F0.5, and precision 1 by the scorer's convention.

### Consensus recall diagnostic

`cweb.consensus` counts only edits where both CWEB annotators propose the same
source start, end, correction and complete ERRANT category on a sentence.
Each distinct agreed edit contributes once. A system matches if the span and
correction agree, regardless of its error label. Only then do we remove the
M, R or U operation prefix to group results by category. Subtypes such as
`VERB:SVA` remain distinct. The JSON gives total and per-category `gold`,
`matched` and `recall`. A zero denominator gives null.

This custom measure isolates agreed corrections. It ignores extra system
edits, so also inspect ERRANT precision and the rate of changes to
sentences both annotators left alone. Some of these changes are valid. The 2,000-row sample contains 207 agreed edits, including 86
punctuation errors and only 3 subject–verb agreement errors. Inspect counts
before interpreting percentages. The same calculation appears under
`cweb_full.consensus` for the whole test set.

### Complete CWEB

The larger run contains all 3,981 generic and 2,864 sponsored website inputs.
The sample forms a subset of this test, so the two scores are correlated.
For a local, deterministic engine, use the same model, dictionary and settings
that produced the sample run. Activate the application environment for
`bench.extend_cweb`.

```sh
python -m bench.extend_cweb desktop
.cache/scoring/bin/python -m bench.standard desktop --corpus cweb-full
```

This checks all 2,000 sample IDs and source strings, reuses their original
predictions, runs the model on the other 4,845 rows and writes
`.cache/desktop-full.jsonl`. Complete scores have a separate
`results/standard-desktop-full.json` report under `cweb_full`.
For a separately prepared engine, export blind inputs with
`python -m bench.standard --export-cweb-full .cache/cweb-all.jsonl`, then use
`--corpus cweb-full --predictions PATH` with that engine's saved outputs.
