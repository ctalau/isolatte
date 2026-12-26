# December 2026 comparison protocol

Start in `grammar-checker/` with Python 3.12 and the [research environment](../README.md#reproduce). Prepare the original sets with `python bench/data/fetch.py` and install the isolated [scoring environment](SCORING.md). Run each engine in a new interpreter. The measured inputs, hypotheses and provider records stay under ignored directories. The desktop editor has no dependency on these comparisons.

## Local and remote checks

* [LibreOffice, Hunspell and the hybrid](../baselines/OFFICE.md) use the same spelling token boundaries. The [Java and Rust adapters](../baselines/README.md) document their bindings. The original LanguageTool 6.8 and the December snapshot both ran in process with Java 21, without premium, n-grams or custom words. The additional vocabulary test is separate.
* LanguageTool [publishes daily snapshots](https://dev.languagetool.org/roadmap). `lt-dec` uses the official [25 December 2026 archive](https://languagetool.org/download/snapshots/LanguageTool-20261225-snapshot.zip), reporting 6.9-SNAPSHOT. The download checks SHA-256. Keep a local copy if needed, since the archive index rotates. Each version must have its own JVM process.
* [Google MediaPipe](../CURRENT.md#reproducing-google-mediapipe-text-proofreader) has a separate environment. [CoEdIT](README.md#coedit-on-runpod) was the earlier GPU control. Google Docs, Word and the Grammarly editor have no live outputs in this repository. [Third-party evidence](../CURRENT.md) remains separate.
* For every system, freeze the dictionary and decoding settings before seeing the outputs. The original writer set helped develop the checker. The technical set was held back for evaluation. Both were written for this project. Results after changing a dictionary are diagnostic only. The public sets could have been seen by upstream models.

Example for the snapshot, after the common preparation described above.

```sh
python -m baselines.languagetool --snapshot
python -m bench.run lt-dec
python -m bench.m2 lt-dec
python -m bench.technical lt-dec
python -m bench.extend_cweb lt-dec
.cache/scoring/bin/python -m bench.standard lt-dec
.cache/scoring/bin/python -m bench.standard lt-dec --corpus cweb-full
```

The example above is offline after setup and scorer downloads. `bench.technical` preserves prior engines if the input digest matches. With `--cached` it scores `.cache/technical-ENGINE.jsonl`. CoEdIT was evaluated before that holdout existed.

## GPT-6 Luna

**The next block makes paid network requests.** It sends public benchmark source text and a fixed instruction to OpenAI through OpenRouter. Run only with authorization for those sources. No labels, filenames, reviewer metadata or local documents are sent. The editor and the standard reproduction script never invoke this runner.

Use an environment variable named `OPENROUTER_API_KEY` and install `requests==2.34.2` in the project environment. `--spend` sets the cumulative USD reservation limit for this run across groups. The Linux runner locks an append-only ledger in `.cache/luna`, reserves a conservative cost before each dispatch and refuses a price above the [listed rates](https://developers.openai.com/api/docs/models/gpt-6-luna). Each reservation uses the input UTF-8 byte length plus 128 tokens for framing, and the maximum output length. An interruption leaves pending reservations charged against the guard. Reuse that directory to resume. Clearing it resets the guard. It cannot limit unrelated use of the same account.

```sh
python -m bench.luna sentences --workers 12 --spend 2
python -m bench.luna technical --workers 12 --spend 2
python -m bench.luna paragraphs --workers 1 --spend 2
python -m bench.luna cweb-extra --workers 12 --spend 2
```

The [runner](luna.py) fixes the OpenAI route, disables provider fallback and reasoning, and uses the model's default sampling settings. Each unbatched chat request asks for only the corrected text. Generation is capped at source bytes plus 128 tokens. A non-stop finish or missing text counts as an unchanged response. HTTP or schema errors interrupt the run. The cache key includes the request payload. A model alias can change, and rerunning can produce different outputs.

Score the cached outputs without making new inference requests.

```sh
python -m bench.usage
python -m bench.run luna --predictions .cache/luna.jsonl
python -m bench.technical --cached luna
python -m bench.m2 luna
python -m bench.paragraphs --cached luna
.cache/scoring/bin/python -m bench.standard luna
.cache/scoring/bin/python -m bench.standard luna --corpus cweb-full
```

[Usage](../results/luna-usage.json) sums each provider response's `usage.cost` including the repeated system prompt. Reported token prices are USD 0.10 per million input and USD 0.50 per million output. Account funding fees and taxes are outside that measurement. One preliminary connectivity check cost USD 0.0000112 and is outside all test groups. We combined the 4,845 additional responses with the 2,000 original hypotheses to complete CWEB. The 245 paragraph requests regroup existing essay inputs. They add cost without adding independent examples.

## Paragraph pairs

`python -m bench.paragraphs` writes source-only input aligned against every P and TITLE in the first official CoNLL-2014 noalt SGML file. It checks every boundary ignoring whitespace, excludes seven title sentences and joins each paragraph's original benchmark sentences with a single space. That gives 1,305 sentences in 245 paragraphs from 50 documents. Both modes use exactly the same word forms and sentence order. Each reference also joins one annotator's sentences. Word counts split on whitespace.

```sh
python -m bench.paragraphs hunspell lightproof harper languagetool hunspell-lt desktop review
python -m bench.paragraphs --cached mediapipe luna
```

The split side concatenates saved sentence outputs. The whole side passes a paragraph to the adapter, which may segment it internally. Both are compared to paragraph references using the [local contiguous edit measure](README.md#scoring-and-latency). A single annotation is selected per paragraph. This avoids assigning a rewrite to an arbitrary source sentence. Paragraph F0.5 is a paired diagnostic. Report the published M² protocol only on sentence runs.

The full-paragraph Luna phase used one HTTP request at a time with a persistent session. The split cost adds the bills for all sentences within each original paragraph. Those calls used up to twelve workers. No split latency estimate is inferred by summing or averaging concurrent requests. These prices assume one pass. Continuous resubmission while typing costs extra.

## Decision model

The [TypeSafe Jev 1.16 evaluation](JEV.md) used the same 4,279 inputs, typed question, threshold and true/false descriptions through OpenRouter. This runner is paid and opt-in. The [Kev instructions](KEV.md) cover the open-weight comparison.

[Bekko System One v0 17M](https://huggingface.co/hotchpotch/bekko-system-one-v0-17m/tree/b886a1f9b91f4e8368d7830080d52d955e2c8dfa/onnx_browser) uses a typed yes/no decision called Noul. It has no correction output. We asked one fixed question about clear grammar, spelling or punctuation errors on the original input. The supplied choices explicitly exclude optional style changes. The model sees only the source string. The 0.5 threshold was fixed in advance. The prompt and threshold were frozen for all five sets. Unanimously edited and unchanged sentences define the two classes. Mixed labels are omitted. AUROC counts a tie as half a success. Balanced accuracy averages sensitivity and specificity.

Run with Node 24, ONNX Runtime Node 1.30.0 and the upstream rendering code. We limited its CPU session to one thread. The adapter verifies hashes of all model files. The model license remains unclear. It is excluded from distribution.

```sh
mkdir -p .cache/bekko
git clone https://github.com/hotchpotch/bekko-system-one .cache/bekko-source
git -C .cache/bekko-source checkout --detach 02806a8f2c6d8e608538f2d84a178bb5c44d7ee2
(cd .cache/bekko-source/browser && npm ci --ignore-scripts --no-audit --no-fund)
sed -i 's/intraOpNumThreads: 4/intraOpNumThreads: 1/' .cache/bekko-source/browser/src/node.js
base=https://huggingface.co/hotchpotch/bekko-system-one-v0-17m/resolve/b886a1f9b91f4e8368d7830080d52d955e2c8dfa/onnx_browser
for file in manifest.json tokenizer.json tokenizer_config.json model.onnx; do
    curl -fsSL "$base/$file" -o ".cache/bekko/$file"
done
node bench/decision.mjs
```

## Audit of changes to unedited inputs

[Sampling code](audit.py) takes the lowest 20 SHA-256 ranks of IDs among changed inputs in the common CWEB sample that both reviewers left alone, separately for six systems. It uses a fixed salt and no severity filter. A system that changes little will have a much higher sampling fraction. The six draws overlap. Identical source and proposal pairs from the same ID are shown once, ordered by an opaque hash. This yielded 91 distinct pairs across 120 judgments. The reviewer saw source context and the proposed difference, with no system labels on the rows.

One AI reviewer assigned one label per pair. A harmful change takes precedence over a valid repair elsewhere. A repair fixes a clear issue, including punctuation. Optional covers style, punctuation conventions and spelling variants. Harm includes new errors, damaged names and changed meanings. Unclear covers missing context or uncertain intent. These decisions are subjective. The reviewer also worked on the evaluation and had seen earlier aggregate results. No human inter-rater agreement is available. Use this audit to find failure modes. It cannot establish true precision for any product.

```sh
python -m bench.audit
python -m bench.audit --score bench/data/audit.json
```

The [labels](data/audit.json) are keyed by a digest of ID, input and output to avoid redistributing test prose. Changed predictions require a fresh review. The script rejects unmatched labels. `bench.outcomes` also reports an exact-string sensitivity check allowing straight and curly apostrophes on every technical case. This supplementary comparison was added after examining a Luna near miss. Original exact scores remain primary.

## Latency and final tables

To reproduce the entire appendix, first run the original local engines in [reproduce.sh](reproduce.sh), then the [Office setup](../baselines/OFFICE.md), the snapshot, MediaPipe and the optional third-party runs above. Preserve the predictions. Run `python -m bench.technical noop hunspell hunspell-lt lightproof` in the main environment. Prepare complete CWEB predictions for the engines in the full table using the [extension commands](SCORING.md#complete-cweb), including `noop`. Run the isolated scorer with `--corpus cweb-full` for each one. Every technical and complete CWEB entry in the checked-in reports needs its matching file for `bench.outcomes`.

After completing the runs, invoke `python -m bench.short_latency` on an otherwise idle machine. It uses each local checker in a new process, one initial request, ten warm-ups with varying input and 100 unique short technical sentences in file order. It checks outputs against the original predictions. All measurements include adapter work. UNO includes a local pipe. The MediaPipe SDK initializes with an additional call. See [the typing benchmark](README.md#scoring-and-latency) for per-character updates. Never rank latency using overlapping dataset jobs.

```sh
python -m bench.outcomes
python -m bench.examples
python -m bench.tables
python -m bench.chart
```

The first command requires saved predictions, validates overlapping CWEB hypotheses, checks original annotation hashes and scores the decision model. The second publishes only the original technical cases. The third regenerates [the tables](../TABLES.md) from aggregate JSON only. The fourth rebuilds the summary chart. Wilson intervals assume independent trials. CoNLL authors, website domains and paired examples can introduce dependence. Small differences and the qualitative review require follow-up on new documents.
