# English grammar checking as of 26 December 2026

**No matched evidence establishes parity with current Word, Google Docs or Grammarly.** The most relevant recent tests separate detection, suggested corrections and changes to clean text. See [local measurements](RESULTS.md) and [earlier product comparisons](RESEARCH.md).

## Current product evidence

* **11 December 2026.** [Falcontext](https://falcontext.com/proofreading-test/) tested 295 English fiction sentences. Grammarly Free, Google Docs and Word for Mac caught 192, 130 and 123 of 215 planted mistakes respectively, including 24, 18 and 15 of 25 grammar mistakes. They flagged 0, 0 and 4 of 80 clean sentences. A competing vendor designed and judged this small test. Only some categories required a correct replacement. These counts give a recent snapshot with no reliable conversion to edit F0.5.
* **March 2026.** [Koltovskaia, Saeli and Rahmati](https://doi.org/10.1016/j.jslw.2026.101283) compared Grammarly to two human annotators on 53 undergraduate essay drafts. They report 92% precision for flags, 91% precision for corrections and 51% recall. Publication date does not identify a product build.
* **2–6 June 2025.** [Virtanen and Toshevska](https://ieeexplore.ieee.org/abstract/document/11132067) report BEA F0.5 of 65.86 for Google Docs and 60.2 for Gemini. Word was included but the public abstract omits its score. [Wu et al., 15 March 2023, Table 2](https://arxiv.org/pdf/2303.13648#page=2) report 63.3 for Grammarly on only 100 CoNLL-2014 sentences with alternative annotations, a different test from the full 1,312-sentence noalt set.

For a matched test, collect each product's first correction on identical fresh inputs. Record product build, locale, dictionary, date and settings. [Word CheckGrammar](https://learn.microsoft.com/en-us/office/vba/api/word.application.checkgrammar) returns a Boolean, [GrammaticalErrors](https://learn.microsoft.com/en-us/office/vba/api/word.document.grammaticalerrors) returns sentences, and [Grammarly Writing Score](https://developer.grammarly.com/writing-score-api.html) returns document scores. None supplies the paired repairs this test needs.

## How Microsoft reduced inference cost

[Microsoft Research, 18 May 2023](https://www.microsoft.com/en-us/research/blog/achieving-zero-cogs-with-microsoft-editor-neural-grammar-checker/) describes optimized Editor endpoints in Word, Outlook and the browser extension. Its client-side design aims to eliminate recurring server inference cost (zero COGS). Aggressive Decoding uses the unchanged source as a draft, verifies many tokens in parallel and resynchronizes after edits. Microsoft reports roughly 2× median and 3× tail speedups over its Marian server baseline. On the client, EdgeFormer favors the encoder, shares parameters and uses quantization and deferred weight loading. The article gives **100 ms and 50 MB RAM as example targets**. It reports over 5× model compression.

[EdgeLM](https://github.com/microsoft/unilm/tree/master/edgelm) lists 11M-parameter pretrained weights and a 9.4M EdgeFormer experiment at 52.7 CoNLL-2014 F0.5. This is a training starting point. Neither source identifies the current Word checkpoint. Microsoft's [Edge Proofreader developer preview](https://learn.microsoft.com/en-us/microsoft-edge/web-ai/proofreader-api) uses Aion Instruct 2.3B locally in Edge 158+, with Linux requiring 159+ and Vulkan GPU drivers.

## Decision models

[TypeSafe introduced Jev on 15 September 2026](https://typesafe.ai/blog/introducing-system-one-models-and-jev). [The OpenDecisions preprint](https://arxiv.org/abs/2610.17205) (revised 19 November) describes predicting probabilities over caller-defined options in one forward pass. A decision model can detect suspicious sentences or choose among proposed edits. A separate generator must supply the possible repairs.

[The 30 September Bekko release](https://huggingface.co/blog/hotchpotch/bekko-system-one-v0-release) includes an [English 17M model](https://huggingface.co/hotchpotch/bekko-system-one-v0-17m). Its ONNX export quantizes the token lookup only. The card leaves licensing unresolved and warns of evaluation overlap. [The local probe](bench/decision.mjs) asks a binary question about the original sentence. A stronger experiment would randomize the order of keep and edit options, measure how often the correct repair is offered, and compare false alarms at matched recall on held-out documents.

We evaluated [Jev 1.16](bench/JEV.md) through the provider's Decisions API and tested [Kev](bench/KEV.md) as the open-weight comparison. [Kev’s release notes](https://github.com/jaredpalmer/kev/blob/d65de5ccbbee0e19db341bc7b1dcf2b8aca55784/docs/releases/kev-1.0.md) describe its Qwen models. Public results on routing or classification suites cannot predict grammar accuracy. [Matched sentence-level results](TABLES.md#decision-models) use one question and a fixed threshold. One limitation of multilingual and domain transfer is sensitivity to nearby terms. [CoCoGEC, Findings ACL 2026](https://aclanthology.org/2026.findings-acl.195/) evaluates context consistency. Our small [dictionary diagnostic](baselines/OFFICE.md) only covers four sentences with the requested terms.

## Published benchmarks

[Goto, Sakai and Watanabe, BEA 2026, Table 2](https://aclanthology.org/2026.bea-1.60.pdf#page=6) compare these systems within one study and link [evaluation code](https://github.com/gotutiyan/gec-llm). CWEB-G measures web prose, BEA-2019 uses W&I+LOCNESS and JFLEG rewards fluency.

| System | CWEB-G F0.5 | BEA test F0.5 | JFLEG GLEU |
|---|---:|---:|---:|
| GECToR BERT base | 40.8 | 70.0 | 55.3 |
| GECToR DeBERTa v3 large | 46.9 | 73.9 | 58.9 |
| T5 v1.1 large | 45.4 | 73.4 | 59.6 |
| Qwen3 8B, four examples and edit voting | 42.9 | 68.7 | 59.8 |

[Karpo and Chernodub, EMNLP Findings 2026, Table 3](https://aclanthology.org/2026.findings-emnlp.1049.pdf#page=9) report 67.08 on CoNLL-2014 and 78.32 on BEA with Gemini 3.1 Pro and batches of 15 ([prompts and code](https://github.com/katerynkarpo/llm-en-gec)). An earlier [ensemble](https://aclanthology.org/2024.bea-1.3/) reached 72.8 and 81.4. These are published results. I could not verify live standings. [BEA moved](https://www.cl.cam.ac.uk/research/nl/bea2019st/) to [Codabench](https://www.codabench.org/competitions/10960/) on 30 January 2026 with ERRANT 3.0.0 replacing 2.0.0. Match the corpus, split, tokenization, references and scorer before comparing. The repository's common edit metric differs from ERRANT, MaxMatch and GLEU.

## Reproducing Google MediaPipe Text Proofreader

[Google's standalone task](https://developers.google.com/edge/mediapipe/solutions/text/text_proofreader) corrects style as well as grammar and spelling. Google does not identify this model as the Docs checker in the linked documentation. [The 19 November 2026 checkpoint](https://huggingface.co/litert-community/MediaPipe-TextProofreader-200M/tree/7f5d1124f2adc535113f671268eca8c5b65df77e) is a 117.6 MB mixed INT4/INT8 Gemma model under [Gemma terms](https://ai.google.dev/gemma/terms). Google reports 980 ms for 100 words on a Pixel 10 Pro CPU. Model file size excludes the runtime and inference cache.

From `grammar-checker/` with [benchmark data](bench/data/README.md) prepared and the project environment active, use a separate Python 3.12 environment for [MediaPipe 1.5.0, 18 December](https://pypi.org/project/mediapipe/1.5.0/). The Linux wheel needs `libGLESv2.so.2` (Debian `libgles2`) even on CPU.

```sh
uv venv --python 3.12 .cache/mpenv
uv pip install --python .cache/mpenv/bin/python mediapipe==1.5.0
export OPENBLAS_NUM_THREADS=1
mp_python=.cache/mpenv/bin/python
"$mp_python" -m baselines.mediapipe_gec --download
python -m bench.run mediapipe --export .cache/gpu-input.jsonl
python -m bench.paragraphs
"$mp_python" -m baselines.mediapipe_gec bench/data/technical.jsonl .cache/technical-mediapipe.jsonl 2> .cache/mp-technical.log
"$mp_python" -m baselines.mediapipe_gec --workers 2 .cache/gpu-input.jsonl .cache/mediapipe.jsonl 2> .cache/mp-main.log
"$mp_python" -m baselines.mediapipe_gec .cache/paragraphs-input.jsonl .cache/paragraphs-mediapipe.jsonl 2> .cache/mp-para.log
python -m bench.run mediapipe --predictions .cache/mediapipe.jsonl
python -m bench.technical --cached mediapipe
python -m bench.paragraphs --cached mediapipe
```

[The adapter](baselines/mediapipe_gec.py) verifies the model SHA-256 and runs offline. Each CPU worker warms up once, then sends one unchanged sentence or whole paragraph per call with a 4,096-token context cap. It uses the SDK's full corrected text. It logs rejected low-quality outputs and UTF-8 decoding failures by ID on stderr and scores those rows as unchanged. Other errors abort the run. Use `--resume` only with unchanged input and append stderr with `2>>` to preserve earlier logs. Per-row wall times in `*.ms.jsonl` exclude startup, queueing and file I/O. The original sentence and paragraph jobs overlapped on a shared host. Use one worker on an idle machine to measure interactive latency.
