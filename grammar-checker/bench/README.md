# Evaluation procedure

Run commands in `grammar-checker/` with the environment from the [main guide](../README.md). The [data guide](data/README.md) lists the annotations, licenses, checksums and retokenization checks. Machine-readable summaries are in [results](../results/). Predictions containing corpus text stay in the ignored `.cache/` directory.

## Scoring and latency

`python -m bench.run ENGINE` applies the first suggested replacement per actionable issue. Earlier proposals win overlaps. All accepted non-overlapping edits are applied from right to left to produce one hypothesis. The program itself only suggests changes. A real user might accept a different combination. Adapters returning full corrected sentences are scored directly. The individual wrappers are local implementations and differ from vendor apps, hosted tiers, and some reference preprocessing.

* **Minimal edits.** Report CoNLL-2014 MaxMatch with `python -m bench.m2 ENGINE`. This is the primary essay metric. The pinned port scores the original two-annotator noalt set.
* **Common edit measure.** Tokenize into words including internal apostrophes and individual punctuation. Extract contiguous edits with Python SequenceMatcher, without autojunk. A true positive requires exactly the same token span and replacement. Choose a single reference per sentence maximizing exact matches, then minimizing the number of gold edits. This can favor conservative systems on mixed annotations. Sum TP, FP and FN across rows. Micro F0.5 is `5TP / (5TP + 4FP + FN)`. Empty denominators are null. These are local comparisons, not official ERRANT, GLEU or MaxMatch. Adjacent errors can merge, alternative correct edits can be missed, and whitespace-only changes vanish from token scores.
* **Sentence outcomes.** For unanimously changed inputs, `fixed` counts exact matches to any full reference. `flagged` counts any change, including an incorrect one elsewhere in the sentence. For unanimously unchanged inputs, `clean_changed` counts every changed string including spacing. Mixed rows contribute to edit scores only and to global counts. Unannotated valid corrections can count as false alarms.
* **Latency.** Per-corpus summaries include nearest-rank p50, p95 and p99 wall times after warm-up, batch one. Their startup measure starts after module imports. Some full-corpus runs overlapped on one CPU host. Use `python -m bench.typing_speed --mode desktop` for the separate interactive measurement. It includes process launch for first response, a fresh worker for typing, a 30-sentence preload and 499 serial JSON round trips. It grows the buffer by 12 distinct lines one character at a time, ending at 1,590 code points. Each request includes the full document. UI scheduling, debounce and rendering are excluded. Use `--binary path/to/isolatte` for the packaged app. Peak resident memory is Linux child-process RSS.

## CoEdIT on RunPod

On 26 December 2026 the measured run used one **Community NVIDIA RTX A4500 at $0.19/hour**. The requested pod had zero persistent volume, a 22 GB container disk, a termination deadline, and a local cleanup handler. The API confirmed Community placement and the hourly rate. The pod was terminated and verified absent 342 seconds after launch. Prorating the quoted compute rate over that entire interval gives about $0.018. This is an estimate, not an invoice. No other GPU was rented for this experiment.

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
