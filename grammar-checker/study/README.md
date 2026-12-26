# December 2026 English proofreading study

[Paper](PAPER.md) · [PDF](Grammar-checking-2026.pdf) · [Published frontier and rescoring](Frontier.md) · [Product studies](Products.md) · [Dataset assessment](Datasets.md) · [Paired uncertainty](Inference.md)

This directory contains experimental inference workers and their evaluation. The offline package remains unchanged. The source editor now also supports the selected private GPU service through an explicit inline mode. The CPU and GPU workers are intended for research. The five pinned checkpoints declare MIT licenses and were trained on cLang-8. Review [the training-data restrictions](Datasets.md#overlap-and-leakage-audit) and all relevant terms before shipping a model. Downloaded weights, third-party corpora and individual hypotheses stay outside Git.

## Editor pilot

[Final recommendation](PAPER.md#123-decision) · [Paired web results](PairedWeb.md) · [Python documentation test](EditorResults.md) · [Judgments and interaction latency](EditorAudit.md)

Use the source installation with the main Python requirements, Tk for the demo and the [Hunspell 1.7 shared library](../baselines/OFFICE.md#reproduction). Inline does not need the legacy ONNX weights. Download the pinned en-US dictionary on the client with `python -m baselines.office`. On the private CUDA machine, follow the upstream checkout and dependency steps in [setup](#data-and-setup) and [CUDA and HTTP](#cuda-and-http). The Web gate is already included. No model fitting or benchmark data is required for serving.

```sh
# GPU host, from grammar-checker with the pinned gec-tagger checkout
export PYTHONPATH="$PWD/.cache/gt"
python -m study.serve web
```

The client only connects to `http://127.0.0.1:8902/probe`. Use a trusted local server or a private authenticated tunnel forwarding that port to the GPU host’s loopback. Keep the unauthenticated inference server off public interfaces. Sentences are sent in full, including any identifiers or inline code in them. Skipping edits to these tokens does not redact them. Triple-backtick blocks are excluded. There is no automatic cloud fallback or provisioning. The app displays failures if the selected service is unavailable.

```sh
# Client, with the service available
python -m checker.desktop --mode inline
# Alternatively, one long-lived worker per editing session
python -m checker --mode inline --jsonl --dictionary project.txt
```

While typing, send an object such as `{"text":"The LLMs is ready. More","typing":true,"cursor":23}`. The cursor and suggestion spans are Unicode code point offsets. A check without `typing` includes the unfinished tail. Use `{"learn":"slop"}` to persist a term, or send `{"ignore":"<id>"}` using an individual edit’s returned ID for a session dismissal. The JSON worker returns suggestions and a corrected preview. Apply only the edit the writer approves to an unchanged buffer. Drop obsolete responses and hold a worker open so unchanged sentences can be reused.

The Tk demo waits 250 ms, keeps inference off the UI thread, and offers **Check now** for unfinished fragments. Use **Ignore** for one occurrence, **Add word** to protect a word across sessions, **Accept** or Ctrl+Enter for one change and Ctrl+Z to undo. A 512-entry sentence cache limits reuse on long documents. Sentence boundaries are heuristic and may misread abbreviations or a pause after a period in code.

## Experiment map

| Profile | Encoder | Decoder and acceptance rule |
|---|---|---|
| Quiet | INT8 DistilBERT | One pass. Filter calibrated for a 2% change rate on untouched CWEB-G development sentences. |
| Assist | Same | Same learned reliability score with cutoff 0.25 after sigmoid. On an unchanged prediction run the existing acronym agreement, repetition and spacing rules. |
| Live | Same | One pass, minimum winning action posterior 0.75. Raise to 0.94 for case and selected punctuation actions. Protect capitalized identifiers. |
| Compact | Same | Up to three passes, posterior at least 0.40. |
| Base | INT8 BERT | Compact policy on the larger backbone. |
| Fast | BF16 ELECTRA-large | One pass, posterior at least 0.40. |
| Guard | Same | One pass, fitted 2% interruption target. |
| Web | BF16 ELECTRA-large, RoBERTa-large, DeBERTa-v3-large | Arithmetic mean of aligned tag probabilities. One pass, fitted 4% interruption target. |
| Editor (inline) | Web plus local client | Protect terms, code and identifiers. Add narrow transposition, repeated function word and acronym agreement checks. |
| Selective | Same three | One pass, at least 0.72, case and punctuation rules as in Live. |
| Ensemble | Same three | Up to three passes, at least 0.40. |

The five underlying English [gec-tagger](https://github.com/scianek/gec-tagger/tree/518cee6e368b4e6465adc3dad62dd92b0d64df65) checkpoints were published on 7 December 2026. We use its encoder definitions, export and morphological transformations under the upstream license. The surrounding decoder, input alignment, abstention rules, pooling, calibration, CPU runtime and benchmark are in this directory. The supplied profiles are exploratory. We looked at earlier results before adding the calibration and fallback policies. No threshold was selected by sweeping test-set F₀.₅.

### Data and setup

Run from `grammar-checker/`. Use the [main environment](../README.md) with Python 3.12 and the [isolated scoring environment](../bench/SCORING.md). The additional upstream checkout is importable through PYTHONPATH. The CPU worker needs its pure Python edit operations. Only model export needs PyTorch and Transformers on the desktop.

```sh
source .venv/bin/activate
mkdir -p .cache
git clone https://github.com/scianek/gec-tagger.git .cache/gt
git -C .cache/gt checkout --detach 518cee6e368b4e6465adc3dad62dd92b0d64df65
export PYTHONPATH="$PWD/.cache/gt"
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
python bench/data/fetch.py
python -m study.ctseg export
python -m study.inputs
```

The two study exports contain only source text, identifiers and paragraph groupings. Input IDs are never tokenized. CTSEG controls are ordinary independent requests. The [data appendix](Datasets.md) covers the limited research uses of the data. A local CUDA host also works. No RunPod account, API key or external scoring service is required for reproduction.

### Desktop

```sh
uv venv .cache/export --python 3.12
uv pip install --python .cache/export/bin/python torch==2.8.0 --index-url https://download.pytorch.org/whl/cpu
uv pip install --python .cache/export/bin/python transformers==4.57.6 onnx==1.20.1 onnxruntime==1.32.0 rich sentencepiece protobuf requests
.cache/export/bin/python -m study.build
python -m study.calibration
printf '%s\n' '{"id":"demo","text":"She go to the park."}' | python -m study.desktop compact ChatGPT LLM slop

for n in live compact base quiet assist; do
    python -m study.desktop "$n" < .cache/study.jsonl > ".cache/study-$n.jsonl"
done
python -m study.timing live compact base quiet assist mixed
```

The CPU-only two-mode experiment starts with `python -m study.desktop quiet ChatGPT LLM slop`. A request such as `{"id":"a","text":"She go to the park.","review":true}` uses Compact decoding for that call only. The next request defaults back to Quiet. The [mixed replay](results/mixed-worker.json) uses Quiet on 100 technical sentences and 499 prefixes, followed by Compact on the 1,305 sentences of 245 paragraphs within one worker.

The personal terms are optional trailing arguments, case folded and matched against individual tokens. They protect the token from direct replacement. Adjacent insertions can still occur. The host editor can store and reload its list. No personalized terms were provided to any scored engine. Send one completed sentence per JSON line, and keep the worker alive between requests. The `model_int8.onnx` file is a build intermediate. The worker loads `model.onnx`, `weights.bin`, `config.json` and `tokenizer.json`. RAM and total distribution size also include runtime dependencies.

[Calibration](calibration.py) labels each proposed single-action change against both CWEB-G dev annotations. An edit counts as supported if its nonempty token diff is contained in either gold diff. We fit penalized logistic regression by Newton updates with an unpenalized intercept and ridge coefficient 2. A SHA-256 partition assigns roughly a third of source texts to calibration, retaining only unchanged controls for threshold selection. A sentence's score is its highest candidate logit. We take the descending order statistic at zero-based index floor(target × 811) and require a strictly higher score. The stored coefficients are in [gate.json](results/gate.json), [guard-gate.json](results/guard-gate.json) and [web-gate.json](results/web-gate.json). The budget applies only to the calibration population.

### CUDA and HTTP

Use a private working copy with the same checkout and PYTHONPATH. The tested image was `pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime` with a single NVIDIA RTX A5000. The Guard and Web fit uses the pinned CWEB-G development files, which the loader downloads on demand. The test-scoring process stays separate. Run the two experiments in fresh processes.

```sh
python -m pip install transformers==4.57.6 rich sentencepiece protobuf
export TOKENIZERS_PARALLELISM=false OMP_NUM_THREADS=2
python -m study.hosted .cache/study-gpu.json .cache/work
python -m study.guard .cache/study-gpu.json .cache/work
for n in fast ensemble selective guard web; do
    cp ".cache/work/$n.jsonl" ".cache/study-$n.jsonl"
    cp ".cache/work/$n.json" ".cache/study-$n.json"
done
cp .cache/work/*-gate.json study/results/
```

To use a profile on a trusted host, run the following in separate terminals. The JSON array holds the sentences of one paragraph in order. The service is single-threaded, listens on loopback and has no authentication of its own. For remote benchmarks use a secured forwarding service. The measurements used a temporary authenticated RunPod HTTPS proxy forwarding to loopback. Keep texts local unless authorized for that service.

```sh
python -m study.serve web --term ChatGPT --term LLM --term slop
curl -sS -d '["The tools is ready.", "We use an LLM."]' http://127.0.0.1:8902/probe
```

For the optional network trace restart the service without terms and run `python -m study.serve web --probe http://127.0.0.1:8902/probe` on the client with the original inputs. Use the actual authenticated tunnel URL to investigate network effects. Two initial calls warm the path. The probe samples every fifth paragraph deterministically. Keep the matching output and request logs for the cost script on the same machine. Reproducing against loopback measures a different network path. The GPU measurements were made on two separate pods supporting the same hardware class. Inference uses synchronized clocks and warmed requests, plus offline batches sorted by length. Requests longer than the encoder limit or with invalid word alignment abstain. BF16 can change a marginal action when padding or batch shape changes.

The first Community instance ran for 459 s including startup and teardown, the second for 207 s, both at USD 0.16/hour. Both were terminated and verified absent. The prorated GPU estimate for those two runs is USD 0.0296. The documentation run on one Community RTX 3090 took 153 seconds including teardown at USD 0.22/hour, about USD 0.0094. The end-to-end UI trace took 211 seconds on one Community RTX A4500 at USD 0.19/hour, about USD 0.0111. Both follow-up pods were terminated and verified absent. A prior benchmark cost approximately USD 0.295 including other APIs, bringing the estimate before the commercial study replays to about USD 0.345. No additional commercial grammar product or LLM calls were made here.

### Scoring and reporting

The controls use existing frozen [standard results](../TABLES.md) and fresh paired runs. Follow the [office setup](../bench/EXPERIMENTS.md) and [existing editor installation](../README.md) to reproduce them. Review v1 requires non-commercial weights. Only the counts replication needs their earlier per-sentence predictions in `.cache/{lt-dec,desktop,review}.jsonl`. Those can be regenerated with the [existing runner](../bench/README.md).

```sh
for n in lt-dec desktop review; do
    python -m study.controls "$n"
    python -m study.ctseg score "$n"
done
.cache/scoring/bin/python -m study.scores live compact base quiet assist fast ensemble selective guard web
python -m study.counts
python -m study.uncertainty
python -m study.cost
python -m pytest -q study
```

To regenerate the tables and PDF from aggregate JSON only, install ReportLab 5.2.0 and the DejaVu Sans and Serif regular and bold TTFs under `/usr/share/fonts/truetype/dejavu`. Rebuilding with no per-request logs should skip the cost script to preserve the measured network summaries.

```sh
python -m study.tables
python -m study.publish
```

### Reproducing the editor decision

From the same environment, regenerate the paired data as in [Technical evaluation](EditorResults.md#reproduce). The CUDA worker uses a blind export and the frozen Web gate. For the main tests, supply the existing Web results and the full local baselines from [the earlier comparison](../bench/EXPERIMENTS.md). Use one Java version per process.

```sh
python -m study.compose
python -m study.editor_eval lt-inline-full
.cache/scoring/bin/python -m study.scores editor lt-inline
OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 .cache/scoring/bin/python -m study.paired_web
python -m study.audit_web --score
python -m study.audit_editor
python -m study.typing_replay
xvfb-run -a python -m study.visible
python -m study.tables
python -m study.publish
```

The audits verify the exact original predictions before using the frozen judgments. New BF16 or tokenizer outputs can invalidate that comparison. For a new audit, use `python -m study.audit_editor --blind` and review the numbered source and proposal pairs in isolation before mapping labels. The timing probe needs a running private service. By default it measures loopback. The measured hosted run used the same probe with a persistent authenticated HTTPS transport. [Measurement details](EditorAudit.md#measuring-time-to-visible-feedback)

### Commercial study replays

[Sahu 2020, all 500 questions](Sahu.md) · [Deckert 2026, six academic passages](Deckert.md) · [Implementation walkthrough](PAPER.md#115-how-a-sentence-becomes-a-suggestion)

These are research-only evaluations. The paper authors supplied all commercial outcomes. Neither the loader nor scorer connects to a commercial checker. Obtain the data and run the [pinned LanguageTool version](../baselines/README.md) in the main environment. The Deckert OCR step needs the specified [Poppler and Tesseract versions](deckert_input.py). If an existing verified transcription is available, use `python -m study.deckert_input --verify-only`.

```sh
python -m study.sahu_data export
curl -fLsS https://ai-ling.publia.org/ai_ling/article/download/68/60/963 -o .cache/deck.pdf
python -m study.deckert_input
python -m study.deckert export
python -m study.sahu_score local
```

For inference, copy only the resulting `.cache/paper-input.jsonl` as `inputs.jsonl` alongside the upstream code, the study package, the bench modules and the pre-existing Web gate. Run `python -m study.sahu_gpu` in the CUDA environment. This checks 500 individual questions followed by 108 sentences in separate requests, once each with Web and Ensemble. The service-time statistics in the trace therefore cover 608 requests per system, excluding five warmups. The script also has a `--cpu` option for research machines that support BF16. Hardware and library versions can change predictions close to a threshold. Copy the output directory back as `.cache/proof-gpu`. No test answer keys or commercial grades are supplied to the model.

```sh
python -m study.deckert split --folder .cache/proof-gpu
python -m study.deckert score
python -m study.sahu_score compose
python -m study.sahu_score score
python -m study.sahu_report
python -m study.deckert_report
python -m study.tables
python -m study.publish
```

The two reports and the paper can be regenerated from committed aggregates with just the last four commands. A separate `python -m study.wu_sensitivity` step uses full archived Editor and Ensemble prediction files and the CoNLL alternative references. It is an exploratory check for a different paper with unreleased sample IDs.

### Replay timing and spend

On the Community RTX 3090, the [GPU trace](results/sahu-trace.json) records p95 of 51.8 ms for Web and 134.5 ms for Ensemble across 608 single-sentence requests each, batch size one. This includes tokenization and model decoding on a warm service. Transport, client rules, typing delays and rendering are excluded. [Editor timing](EditorAudit.md#measuring-time-to-visible-feedback) covers the longer path. A separate CPU BF16 check of Web produced identical revised sentences for all 608 inputs. We did not complete a CPU timing run of the ensemble.

The three allocated Community instances took approximately 178 seconds at USD 0.22/hour (CUDA startup failure), 317 seconds at USD 0.19/hour (startup delay), and 243 seconds at USD 0.22/hour (successful run). All were terminated and verified absent. Estimated additional GPU cost is USD 0.043, bringing cumulative study spending to about USD 0.39 including the earlier API comparisons. These are prorated estimates, not a billing statement.

### Spelling and DeepSeek follow-up

Recreate the joint source files, Web controls and Ensemble predictions above first. The spell experiment reuses frozen predictions for Sahu, Deckert, full CWEB and CTSEG. Use the export environment with Torch, Transformers and the shared Hunspell library. For BERT, download the original uncased weights separately.

```sh
mkdir -p .cache/mlm
for f in config.json tokenizer.json vocab.txt model.safetensors; do
    curl -fLsS "https://huggingface.co/google-bert/bert-base-uncased/resolve/86b5e0934494bd15c9632b12f734a8a67f723594/$f" -o ".cache/mlm/$f"
done
python -c "from study.ctseg import pairs,inputs;open('.cache/ct-selected.jsonl','w').write(inputs([p for p in pairs() if p.index==0]))"
.cache/export/bin/python -m study.context_spell
.cache/export/bin/python -m study.context_spell --ct
```

The next commands send public benchmark text to OpenRouter and incur usage charges. They require OPENROUTER_API_KEY. Only run on permitted research inputs. The first four commands resume by ID. Start with empty caches when changing a model or prompt. Check the first stage has 1,028 or 526 unique replies before running its second stage. The timing probe makes a fresh pair of calls per input and excludes those outputs from quality scoring.

```sh
python -m study.deep_review 1028
python -m study.deep_review 1028 --critic
python -m study.deep_review 526 --ct
python -m study.deep_review 526 --ct --critic
python -m study.deep_probe
python -m study.spell_trial
python -m study.spell_audit
```

The prompts and spelling policies were held fixed across all three tests. We knew the earlier Ensemble results and the tasks in the two papers. We did not fit thresholds on the new predictions, provide model answers, include dataset names in prompts, or choose among outputs using the key. We ran CTSEG after examining aggregate results on the two studies. As with all public benchmarks, prior exposure in training is unknown. Results from hosted models can vary even at temperature zero. Retain the local files to reproduce the same audit.
