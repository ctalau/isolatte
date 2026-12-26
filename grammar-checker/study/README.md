# December 2026 English proofreading study

[Paper](PAPER.md) · [PDF](Grammar-checking-2026.pdf) · [Published frontier and rescoring](Frontier.md) · [Product studies](Products.md) · [Dataset assessment](Datasets.md) · [Paired uncertainty](Inference.md)

This directory contains experimental inference workers and their evaluation. The packaged editor in the parent directory is unchanged. The new workers run independently and do not send text elsewhere unless the operator chooses remote hosting. The CPU and GPU workers are intended for research. The five pinned checkpoints declare MIT licenses and were trained on cLang-8. Review [the training-data restrictions](Datasets.md#overlap-and-leakage-audit) and all relevant terms before shipping a model. Downloaded weights, third-party corpora and individual hypotheses stay outside Git.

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

The recommended two-mode worker starts with `python -m study.desktop quiet ChatGPT LLM slop`. A request such as `{"id":"a","text":"She go to the park.","review":true}` uses Compact decoding for that call only. The next request defaults back to Quiet. The [mixed replay](results/mixed-worker.json) uses Quiet on 100 technical sentences and 499 prefixes, followed by Compact on the 1,305 sentences of 245 paragraphs within one worker.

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

The first Community instance ran for 459 s including startup and teardown, the second for 207 s, both at USD 0.16/hour. Both were terminated and verified absent. The prorated GPU estimate for this study is USD 0.0296. A prior benchmark cost approximately USD 0.295 including other APIs. No additional commercial grammar product or LLM calls were made here.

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
