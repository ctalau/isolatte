# English evaluation sets

Use the Python 3.12 environment from the [setup guide](../../README.md) in
`grammar-checker/`. The data fetcher uses the standard library. Download for
research use subject to the terms below.

```sh
python bench/data/fetch.py
python -m bench.run noop
python -m bench.m2 noop
```

The fetcher checks the release archive and the final JSONL checksums. It caches
downloads under `bench/data/cache/`. Remove a failed download there to retry.
The original writer and technical examples can be distributed with this project. Keep the downloaded
corpora, prediction text and scorer out of the desktop distribution.

| Set | Sentences | References each | All unchanged | Mixed | All edited |
| --- | ---: | ---: | ---: | ---: | ---: |
| Writer | 120 | 1 | 60 | 0 | 60 |
| CWEB | 2,000 | 2 | 1,249 | 472 | 279 |
| CoNLL-2014 | 1,312 | 2 | 136 | 275 | 901 |
| JFLEG | 747 | 4 | 32 | 150 | 565 |

Each row supplies a stable `id`, source `text`, list of corrected strings `refs`
and a `category`. Mixed means at least one annotator changed the source and at
least one kept it. All edited means each annotator changed something, even if
their corrections differ. Report change rates on unanimously unchanged rows.
Annotations can miss errors or reject valid alternatives. Keep scores separate
by corpus since the frequency and kinds of errors vary greatly. These are
evaluation data. The writer set also informed rule development and should be treated as diagnostic.

A separate [technical holdout](technical.jsonl) adds 100 original short examples,
50 erroneous and 50 clean. They cover software instructions, messages and model
terminology. The examples were written independently without running the
checkers against them. The first run used frozen correction logic. A subsequent
fix suppressed a native logging call that interfered with JSON Lines, and
editor boundary handling was hardened. The holdout is small and deliberately
balanced. It is not representative of the real frequency of errors.
`python -m bench.technical` runs the local engines and writes
`results/technical.json`. CoEdIT has no technical run. The later decision and hosted-service evaluations used the source strings only.

The [full CWEB extension](../SCORING.md#complete-cweb) uses all 6,845 website sentences, including the 2,000 listed above. Of these, 4,335 were untouched by both annotators. The [paragraph study](../EXPERIMENTS.md#paragraph-pairs) reuses the CoNLL essay material. The [audit labels](audit.json) contain hashes and single-reviewer judgments, without source or prediction text.

## What each set measures

- **Writer** pairs a single intended correction with a related clean control.
  Five pairs per category cover everyday and technical writing, including
  agreement across intervening words, regular and exceptional articles,
  contractions, legitimate repetition and contexts containing ChatGPT, LLM or
  slop. The cases were authored for this experiment. They test specific
  capabilities. Five examples per class cannot establish production quality.
- **CWEB** measures the risk of overcorrecting real web prose. We take 1,000
  rows apiece from raw CWEB-G (generic) and CWEB-S (sponsored) test files.
  Within each stratum the lowest SHA-256 digests of the one-based IDs, e.g.
  `cweb-g-0001`, win. This selection uses neither annotations nor system output.
  The balanced sample differs from the original stratum weights. Use both raw
  references. See [Flachs et al., EMNLP 2020](https://aclanthology.org/2020.emnlp-main.680/)
  and the [pinned release](https://github.com/SimonHFL/CWEB/tree/08d1da0ff2b78885b1f060b4fa11460a98eb9218)
  under [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/).
- **CoNLL-2014** covers university essays and minimal corrections. Every test
  sentence comes from the official release 3.2, including fragments and
  occasional references deleting the whole fragment. We apply the two
  original `noalt` M2 annotations separately using source token offsets.
  The [shared task](https://www.comp.nus.edu.sg/~nlp/conll14st.html) distributes
  this test set freely with copyright retained by
  [Ng et al., 2014](https://aclanthology.org/W14-1701/). No NUCLE training data
  are downloaded.
- **JFLEG** uses the full test source and four fluency rewrites per sentence.
  A valid minimal fix can fall short of the reference rewrites. See
  [Napoles et al., EACL 2017](https://aclanthology.org/E17-2037/) and
  [Heilman et al., ACL 2014](https://aclanthology.org/P14-2029/). The
  [release](https://github.com/keisks/jfleg/tree/ee06ff806a208aba815ac45313f4e750a48330a5)
  is [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/).

The CoNLL and JFLEG releases separate most punctuation and contractions with
spaces. The same deterministic detokenization runs on input and references so
that a checker sees ordinary prose. This approximation loses information about
original whitespace and some quotation marks. CWEB is already untokenized.
The common edit metric from `bench.run` differs from the papers' M², ERRANT and
GLEU metrics. Compare it only within this experiment.

## CoNLL-2014 MaxMatch

`python -m bench.m2 ENGINE` reads `.cache/ENGINE.jsonl`, requires exactly one
`corrected` string for each CoNLL ID and ignores the other corpora. Supply
`--predictions PATH` for another file. It scores all rows in the original order
against `noalt/official-2014.combined.m2` and writes
`results/ENGINE-m2.json`. Scores range from 0 to 1. The scorer chooses among
annotations using cumulative F0.5, so file order matters. An unchanged run
returns precision 1 by convention, recall 0 and F0.5 0.

The external scorer is a [pinned Python 3 port](https://github.com/Katsumata420/m2scorer_python3/tree/0c889bcdee1142a59d412771b3522d668f29d60a)
of NUS MaxMatch 3.2, run as a separate process with its default options.
The helper checks all three source files against SHA-256 digests before running
them. See [Dahlmeier and Ng, NAACL 2012](https://aclanthology.org/N12-1067/).

The scorer expects tokenized text. We reuse source token boundaries in
unchanged spans and approximate Treebank tokenization of changed words,
punctuation and contractions without consulting the gold edits. All 1,312
unchanged inputs round-trip exactly. Feeding the detokenized references back
through this process reproduced 2,618 of 2,624 token sequences. The six
differences involve duplicate periods. Pure spacing changes can disappear
and novel punctuation can still incur tokenization errors. This measures the
end-to-end system including that conversion.
