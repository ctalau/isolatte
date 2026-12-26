# Independent technical prose diagnostic

## Design

We froze **1,020 inputs** from the [Python 3.15.3 Standard Library documentation](https://www.python.org/ftp/python/doc/3.15.3/) released on 8 December 2026. A separate AI agent wrote the deterministic generator without seeing model predictions on these inputs. Sampling and edit construction use no model. This measures a checker's response to a known mutation and its tendency to change published technical prose.

| Inputs | Rows | Distinct pages | Purpose |
|---|---:|---:|---|
| Original side of pairs | 360 | 108 | Does a fix leave the neighbouring valid form intact? |
| One injected error per original | 360 | Same 108 | Can the checker restore the original wording? |
| Untouched paragraphs | 300 | 73 other pages | How often does it intervene without a planted error? |

The third group is sampled before any search for editable words, on disjoint documentation pages. It estimates the intervention rate on eligible published paragraphs. The paired controls were selected specifically because a rule could change them. Keep these denominators separate.

## Sampling and blinding

1. Verify the [HTML archive](https://www.python.org/ftp/python/doc/3.15.3/python-3.15.3-docs-html.zip) against the digest in [editor_data.py](editor_data.py). Scan library HTML files in pathname order. Take plain paragraph tags in the main content, render inline text, decode HTML entities and collapse whitespace. Retain the text of inline code, emphasis and keyboard labels while masking their offsets from mutation.
2. Select likely standalone sentences of 9–32 whitespace-delimited words. Require a prose opening, a finite verb from a fixed list and a final period. Exclude apparent multi-sentence paragraphs, lists, version notices, footnotes, unmatched parentheses, adjacent identical words and noisy punctuation. Filter nominal fragments using the position of the verb. Deduplicate after case folding. This leaves 1,629 paragraphs on 226 pages.
3. Identify each original by filename and the one-based ordinal of its plain paragraph tag. Hold out pages whose filename SHA-256 integer is divisible by three. Rank their paragraphs by the SHA-256 of `source-` plus that identifier and take 300, at most eight per page.
4. On remaining pages, enumerate eligible single-span changes. Within each category order candidates by SHA-256 of the paragraph ID, character offset and category. Select in the table order below. Use each original once, at most four times per page per category and ten times per page overall. Reject duplicate outputs. The caps below apply per original lowercased token in a category. They limit domination by a few frequent words.
5. Blind each input with `ed-` and the first 20 hex characters of its text digest. Sort by this opaque ID. Send only the isolated sentence to the checker. Do not pass paired rows together as a shared prompt or expose the source map.

| Category | Pairs | Pages | Token cap | Operation |
|---|---:|---:|---:|---|
| Agreement | 60 | 40 | 35 | Change verb agreement after a pronoun or short noun phrase |
| Modal | 60 | 38 | 32 | Inflect a bare verb after a modal |
| Infinitive | 60 | 44 | 32 | Inflect a verb after infinitival “to” |
| Article | 60 | 42 | 30 | Swap “a” and “an” before selected lowercase words, avoiding ambiguous initials |
| Spelling | 60 | 40 | 12 | Substitute a predefined misspelling |
| Repetition | 60 | 45 | 12 | Duplicate one function word |

## Checks and limitations

All 1,020 inputs are distinct after Unicode NFKC, whitespace collapse and case folding. The same check found no intersections with 12,280 earlier inputs from full CWEB, CoNLL, JFLEG, Writer, Technical and both CTSEG sides. This is independence from those evaluation strings. Public Python documentation or close predecessors may be present in pretraining.

The original paired rows have a median of 18 words and the separate untouched rows 17. Respectively 251 and 243 include masked inline markup. The agent inspected sentence and mutation samples while developing the filters, including 18 variants across all six categories and 10 untouched rows after freezing. Automated tests replay the exact legal mutations, verify page separation and check that changing enumeration order preserves the sample.

**One planted error means one controlled edit.** Published sources still contain occasional awkward wording and punctuation, including apparent comma splices. A correction can be helpful even when it departs from the published string. Report exact restoration, preservation of the corresponding original and intervention on independently sampled paragraphs. Establish harmful false alarms by adjudication. Error types are artificially balanced and often conspicuous. This corpus excludes longer prose, prose with many symbols, actual keystrokes and much sentence context. Results cannot establish a population error rate, semantic preservation or performance on subtler naturally occurring mistakes.

## Reproduction and rights

From `grammar-checker/` run the following commands.

```sh
python -m study.editor_data export
python -m unittest study.test_editor_data
```

All files stay under ignored `.cache/`. The only file needed for inference is `editor-blind.jsonl` with `id,text`. Its SHA-256 is `e4d70a013b3faeceeb14d762dad6abff6e66bf3eb7ddead5b76ff50768083511`. The scoring key `editor-pairs.jsonl` contains `id,text,corrupted,category,source_id,error_id`. The separate page map `editor-untouched.jsonl` contains `id,source_id`. In these two files `id` locates the published paragraph and the other IDs refer to blind rows.

Python documentation is distributed under the [PSF License Version 2](https://docs.python.org/3.15/license.html). The source is credited to the Python Software Foundation and contributors. The transformations above are local research modifications. This repository distributes the generator and aggregate measurements only. Retain the upstream license and notices with any subsequent distribution of the text.
