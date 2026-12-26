# Evaluation procedure

Run commands in `grammar-checker/` with the environment from the [main guide](../README.md). The [data guide](data/README.md) lists the annotations, licenses, checksums and retokenization checks. Machine-readable summaries are in [results](../results/). Predictions containing corpus text stay in the ignored `.cache/` directory.

## What to run

| Question | Measurement | Reproduction |
|---|---|---|
| Can an engine correct learner essays with minimal changes? | CoNLL-2014 test M² on 1,312 sentences | [M² scorer](data/README.md#conll-2014-maxmatch) |
| Can it improve fluency? | JFLEG test GLEU on 747 sentences | [GLEU](SCORING.md#jfleg-test-gleu) |
| Does it detect the correct span and suggest the right change on websites? | CWEB ERRANT on the same 2,000 inputs for all systems, plus all 6,845 for selected engines | [Standard metrics](SCORING.md) |
| Which inputs prompt unnecessary suggestions? | Changes on unanimously untouched references and a blinded qualitative sample | [Audit](EXPERIMENTS.md#audit-of-changes-to-unedited-inputs) |
| What does the user see in technical writing? | [Outputs](../EXAMPLES.md) for all 100 technical cases, plus a separate [vocabulary test](../baselines/OFFICE.md) | [Local runs](EXPERIMENTS.md) |
| Does the whole sentence need attention? | Fixed yes/no question to typed decision models | [Jev](JEV.md) and [local models](EXPERIMENTS.md#decision-model) |
| How much does remote proofreading cost? | Response-level charges for the same 245 paragraphs sent whole or split | [Luna](EXPERIMENTS.md#gpt-6-luna) |

[Inspect the full results](../TABLES.md). The public research corpora overlap between experiments. In particular, adding all CWEB rows to the common benchmark increases the number of unique sentence IDs by 4,845. The original 4,179 inputs and 100 technical cases therefore expand to 9,124 distinct IDs across all runs. Check each system's actual coverage in the tables.

## Scoring and latency

`python -m bench.run ENGINE` applies the first suggested replacement per actionable issue. Earlier proposals win overlaps. All accepted non-overlapping edits are applied from right to left to produce one hypothesis. The program itself only suggests changes. A real user might accept a different combination. Adapters returning full corrected sentences are scored directly. The individual wrappers are local implementations and differ from vendor apps, hosted tiers, and some reference preprocessing.

* **Minimal edits.** Report CoNLL-2014 MaxMatch with `python -m bench.m2 ENGINE`. This is the primary essay metric. The pinned port scores the original two-annotator noalt set.
* **Common edit measure.** Tokenize into words including internal apostrophes and individual punctuation. Extract contiguous edits with Python SequenceMatcher, without autojunk. A true positive requires exactly the same token span and replacement. Choose a single reference per sentence maximizing exact matches, then minimizing the number of gold edits. This can favor conservative systems on mixed annotations. Sum TP, FP and FN across rows. Micro F0.5 is `5TP / (5TP + 4FP + FN)`. Empty denominators are null. These are local comparisons, not official ERRANT, GLEU or MaxMatch. Adjacent errors can merge, alternative correct edits can be missed, and whitespace-only changes vanish from token scores.
* **Sentence outcomes.** For unanimously changed inputs, `fixed` counts exact matches to any full reference. `flagged` counts any change, including an incorrect one elsewhere in the sentence. For unanimously unchanged inputs, `clean_changed` counts every changed string including spacing. Mixed rows contribute to edit scores only and to global counts. The legacy JSON key `false_alarm` denotes a change rate. Valid alternatives, spelling conventions and unannotated real errors can all count toward it.
* **Latency.** Per-corpus summaries include nearest-rank p50, p95 and p99 wall times after warm-up, batch one. Their startup measure starts after module imports. Some full-corpus runs overlapped on one CPU host. Use `python -m bench.typing_speed --mode desktop` for the separate interactive measurement. It includes process launch for first response, a fresh worker for typing, a 30-sentence preload and 499 serial JSON round trips. It grows the buffer by 12 distinct lines one character at a time, ending at 1,590 code points. Each request includes the full document. UI scheduling, debounce and rendering are excluded. Use `--binary path/to/isolatte` for the packaged app. Peak resident memory is Linux child-process RSS.

## CoEdIT on RunPod

On 26 December 2026 the measured run used one **Community NVIDIA RTX A4500 at $0.19/hour**. The requested pod had zero persistent volume, a 22 GB container disk, a termination deadline, and a local cleanup handler. The API confirmed Community placement and the hourly rate. The pod was terminated and verified absent 342 seconds after launch. Prorating the quoted compute rate over that entire interval gives about $0.018. This is an estimate, not an invoice. The [Kev experiment](EXPERIMENTS.md#decision-model) has a separate GPU record.

Generate an input file locally. Only IDs and source sentences are needed. No project documents, reference corrections or provider credentials go into the model job.

```sh
python -m bench.run coedit --export .cache/gpu-input.jsonl
```

The measured job used `pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime`. On an already provisioned GPU, with the input and [coedit.py](coedit.py) in its working directory, the equivalent commands are

```sh
python -m pip install transformers==4.51.3 sentencepiece protobuf huggingface_hub==0.30.2
python coedit.py gpu-input.jsonl coedit.jsonl
```

The model uses a fixed instruction, pinned safetensors, BF16, greedy generation and a 256-token output cap. Single-sentence latency uses the first 120 rows after one warm-up, without network time. Quality uses batches of 32 sorted by input length, restored to input order. The [timing log](../results/coedit-gpu.json) records the revision and versions. CoEdIT is a research model and is separate from the Grammarly product. Recover the output, terminate the temporary pod and score locally.

```sh
python -m bench.run coedit --predictions .cache/coedit.jsonl
python -m bench.m2 coedit
```

## Current product comparison

Export the same inputs with `python -m bench.run external --export .cache/blind.jsonl`. A smaller original set is available with `--corpus writer`. Keep the same IDs and use one unchanged source or corrected string per row, for example `{"id":"writer-001","corrected":"The report lists three exceptions."}`. Never expose the reference field. Record the date, product version, plan, English locale, dictionary, style settings and whether rechecks were permitted. Use one top suggestion per actionable issue for the closest match. Preserve the suggested spans separately if detection is of interest. Check third-party data permissions before any external use.

```sh
python -m bench.run product --predictions .cache/product.jsonl
python -m bench.m2 product
```

Missing or duplicate IDs fail validation. For a writer-only file add `--corpus writer` to the first scoring command and omit the CoNLL command. For a parity decision, blind reviewers to the product, adjudicate ambiguous suggestions and compare on freshly sampled writing from the intended domain. Set tolerances for both correction quality and false alarms before collecting scores.
