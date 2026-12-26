# English grammar checking on a desktop

Evidence reviewed on 26 December 2026. Scores below are from the cited papers and model cards. For this experiment’s measurements, see the [benchmark report](RESULTS.md).

## What would establish parity?

Jakub Náplava ran five products on the **same 400 randomly sampled English CoNLL-2014 sentences** on 21 November 2021. He accepted each first suggestion until the product stopped, using only Correctness in Grammarly. The procedure used Moses detokenization and UDPipe retokenization. These figures are historical context. The sample, preprocessing and product versions all limit comparison with a new run. [Thesis, §2.4 and Table 2.2](https://dspace.cuni.cz/bitstream/handle/20.500.11956/174730/140102103.pdf?isAllowed=y&sequence=1#page=23)

| 2021 product | Precision | Recall | F0.5 |
|---|---:|---:|---:|
| Google Docs | 66.12 | 40.25 | 58.59 |
| Grammarly Education | 56.51 | 39.20 | 51.92 |
| Writefull Premium 2021.18.1 | 48.27 | 30.13 | 43.08 |
| LanguageTool 5.5.1 Basic | 37.99 | 15.08 | 29.13 |
| Office 365 Word 16.0.14709.41008 | 33.98 | 12.03 | 24.90 |

I found no corresponding public comparison with December 2026 builds. To test parity, freeze a fresh sample of clean and erroneous sentences, keep the same language variant and custom dictionary in every product, disable style rewrites, and save both the flagged spans and first fixes per sentence. Record product, plan, settings and date. Score detections separately from correct repairs. Blindly adjudicate disputed suggestions, including meaning changes. Compare paired differences in edit F0.5 and clean-sentence false alarms, with confidence intervals and an agreed tolerance for each. A high score on learner essays alone leaves a large gap in the evidence.

## Which approaches merit a benchmark?

* **Parallel edits.** A GECToR encoder predicts an edit for each word in one pass. Its fixed vocabulary makes omissions and uncommon replacements difficult. The original paper reported 65.3 CoNLL-2014 F0.5 for its best single model. In a 2026 replication, BERT-base GECToR scored 70.0 on BEA-2019 test and only 40.8 on CWEB-G test. Website prose has fewer mistakes, which makes the cost of unnecessary edits much more visible. [Omelianchuk et al., 2020](https://aclanthology.org/2020.bea-1.16/), [Goto et al., 2026, Table 2](https://aclanthology.org/2026.bea-1.60.pdf#page=6), [CWEB](https://aclanthology.org/2020.emnlp-main.680/)
* **Rules and spelling.** [Harper](https://github.com/Automattic/harper) offers a local Rust engine under Apache 2.0. [LanguageTool core](https://github.com/languagetool-org/languagetool) offers a Java baseline under LGPL 2.1 or later. Its [local server](https://dev.languagetool.org/http-server) lacks the hosted AI rules. Check spelling and mechanics separately from contextual grammar. A user dictionary should suppress an erroneous spelling warning for a name while leaving an adjacent agreement error visible.
* **Generation.** A fine-tuned 27B Gemma 2 reached 78.70 BEA-test F0.5. A 2026 prompting study reached 78.32 with Gemini 3.1 Pro and batches of 15. Neither result measures single-sentence CPU latency. [Staruch et al., Table 7](https://aclanthology.org/2025.bea-1.9.pdf#page=8), [Karpo and Chernodub, Table 3](https://aclanthology.org/2026.findings-emnlp.1049.pdf#page=9)

## Model choices and distribution

Sizes use decimal MB or GB for weights on disk, excluding runtime memory and dependencies. License entries reflect the publishers’ declarations. Keep model licenses and notices, mark modified files, and check runtime and dictionary terms separately before distribution.

| Candidate | Published artifact | Trade-off |
|---|---|---|
| [OGrammar 1.0, Nov 2026](https://huggingface.co/zazzn/og-gector-bert-en/blob/fbf135d47616fa5063d59b50040d3928aa841646/README.md) | 109 MB INT8, Apache 2.0 | BERT, 990 tags. Fine-tunes Proofbird 1.2.2 with targeted errors and matched correct examples. The card’s 4.84 ms is a four-thread mean with the author’s pipeline. |
| [Proofbird 2.5.2, Dec 2026](https://huggingface.co/proofbird/gector-bert-en/blob/2afde13759fb56bdb2b3d72ccd94dc16a2adbe10/README.md) | 433 MB FP32, Apache 2.0 | 635 tags. Quantization can shrink the weights. The author reports 0/90 planted omissions fixed. The app applies extra safeguards beyond its Python demo. |
| [RoBERTa INT8 export, Jul 2026](https://huggingface.co/Zaid-Hossain/gector-roberta-onnx/blob/090bbffce6ebae66186313105b70242e3ee9252a/README.md) | 128 MB INT8, [non-commercial only](https://huggingface.co/gotutiyan/gector-roberta-base-5k) | A research control with roughly 5,000 tags and a broader replacement vocabulary. |
| [CoEdIT-large](https://huggingface.co/grammarly/coedit-large/blob/5637bcdf9d8d4419f97c8cfea36f7d35c79232b6/README.md) | 3.13 GB FP32, CC BY-NC 4.0 | Generative research control with 770M parameters. This model does not establish Grammarly product quality. |
| [Kotoshu grammar-en-cc, Oct 2026](https://huggingface.co/kotoshu/grammar-en-cc/blob/39459823b2353715a30e2a2ed660e64c79e1535b/README.md) | 129 MB INT8, Apache 2.0 card | Tested via a local decoder. The author reports CoNLL-2014 M² F0.5 of 33.7. Review training data provenance first. |
| [Google MediaPipe Proofread 200M](https://developers.google.com/edge/mediapipe/solutions/text/text_proofreader) | Mixed INT4/INT8, Gemma terms | Candidate for a slower review pass. Google measures 980 ms for 100 words on a Pixel 10 Pro CPU. |

Both BERT candidates build on [Patrick Andrew Hartnett’s Proofbird](https://huggingface.co/proofbird/gector-bert-en). Its [NOTICE](https://huggingface.co/proofbird/gector-bert-en/blob/2afde13759fb56bdb2b3d72ccd94dc16a2adbe10/NOTICE) credits the European Parliament. [OGrammar’s NOTICE](https://huggingface.co/zazzn/og-gector-bert-en/blob/fbf135d47616fa5063d59b50040d3928aa841646/NOTICE) adds the fine-tuning sources, including Leipzig, Tatoeba and C4. Review the selected model’s complete notices before packaging.

The [CoEdIT dataset](https://huggingface.co/datasets/grammarly/coedit) carries an Apache 2.0 label. The [paper](https://arxiv.org/pdf/2305.09857#page=13) describes using corpora including NUCLE and W&I+LOCNESS, which the [BEA organizers](https://www.cl.cam.ac.uk/research/nl/bea2019st/) distribute for non-commercial use. Check rights to the exact subset used for training any commercial derivative.

For the optional non-commercial control, run `python -m baselines.roberta` once after installing the checker dependencies. The [adapter](baselines/roberta.py) verifies the four pinned downloads, uses two CPU threads, reads the first subword’s top label, and stops on a repeat or after five passes. It uses no confidence floor, preserves gaps around unchanged words and skips inputs over 512 encoded tokens. Its raw-text splitting and spacing heuristics differ from a pretokenized research run.

## Next experiment

Collect licensed examples of missing articles, prepositions and verb complements alongside correct look-alikes. Include real names and acronyms in both groups. Split by document before creating training variants. Test whether a small classifier that scores proposed edits improves precision at matched recall, following [elementary edit ranking](https://aclanthology.org/2022.emnlp-main.785/). Run it only when the first pass proposes a change. Check the effect on clean prose and p95 CPU latency before adding it to the typing path.
