# The research frontier in English grammatical error correction

Research appendix · Literature and public predictions available by 26 December 2026

**The highest verified ensemble results in this review came from two different configurations.** Edit voting with seven systems reached 81.4 F₀.₅ on the BEA-2019 blind test. Adding two ranking paths pushed CoNLL-2014 to 72.8 but lowered BEA to 81.1. On a single prompted model, the strongest matched 2026 result we found was 67.08 on CoNLL and 78.32 on BEA. We reproduced the 72.8 from the authors’ outputs. No paper in this comparison establishes all three of high correction quality, low latency and small memory use on one common workload. [Omelianchuk et al., BEA 2024, Table 4](https://aclanthology.org/2024.bea-1.3.pdf#page=7) · [Karpo and Chernodub, Findings EMNLP 2026, Table 3](https://aclanthology.org/2026.findings-emnlp.1049.pdf#page=9)

## Search and eligibility

We screened 81 title matches from the [ACL Anthology bibliography](https://aclanthology.org/anthology.bib.gz) for 2025–26, including 23 for 2026. After stripping BibTeX braces, the title filter was case-sensitive `GEC` or case-insensitive `gramma.*(err|check|correct)|proofread`. We supplemented this with searches of arXiv, journal sites and cited papers using the benchmark names, *minimal edit*, *overcorrection*, *LLM*, *on-device*, *latency* and *speculative decoding*. We kept papers with identifiable English evaluations, extracting scores from the authors’ tables and separating preprints. Older papers remain where they supply an unusually strong result, an identifiable deployment measurement or a protocol control. A title search misses some editing work, and the index changes over time. This targeted review gives reproducible comparators within those limits.

These are **research systems**. A paper with Grammarly or Microsoft authors does not identify a production build. [Product studies and hardware measurements](Products.md) are separate. See also [dataset validity and controlled syntax tests](Datasets.md).

## Minimal-edit test results

Values are **precision / recall / F₀.₅** in points. A hit requires both the correct source span and an accepted replacement. Recall here measures repairs. It cannot tell us how often the interface would have underlined the right word. CoNLL uses 1,312 sentences and MaxMatch (M²). BEA uses 4,477 sentences and ERRANT. Test-server and scorer versions differ across years. Treat small cross-paper differences cautiously. This repository has no BEA blind submission.

### Models trained for correction and ensembles

| System and primary evidence | CoNLL-2014 test | BEA-2019 test |
|---|---:|---:|
| [Bout et al., EMNLP 2023, Table 2](https://aclanthology.org/2023.emnlp-main.355.pdf#page=6) · 400M BART, alignment prediction and temperature scaling | 78.00 / 49.12 / 69.79 | 80.88 / 61.15 / 75.97 |
| [Omelianchuk et al., Table 2](https://aclanthology.org/2024.bea-1.3.pdf#page=3) · GECToR-2024 edit tagger | 75.0 / 44.7 / 66.0 | 77.7 / 59.0 / 73.1 |
| [Liang et al., COLING 2025, Table 2](https://aclanthology.org/2025.coling-main.229.pdf#page=6) · Mistral 7B, edit-wise preference optimization | 76.71 / 52.56 / **70.26** | 78.16 / 68.07 / 75.91 |
| [Staruch et al., BEA 2025, Table 7](https://aclanthology.org/2025.bea-1.9.pdf#page=8) · Gemma 2 9B, training schedule | 75.74 / 51.47 / 69.24 | 79.87 / 68.90 / 77.41 |
| Same study · Gemma 2 27B, training schedule | 77.38 / 47.88 / 68.89 | 82.28 / 67.03 / **78.70** |
| [Omelianchuk et al., Table 4](https://aclanthology.org/2024.bea-1.3.pdf#page=7) · seven-system vote | 83.7 / 45.7 / 71.8 | 87.3 / 64.1 / **81.4** |
| Same study · second vote over the seven-system vote, weighted GRECO and GPT-4 rankings | 83.9 / 47.5 / **72.8** | 86.1 / 65.6 / 81.1 |

The seven sources were two fine-tuned Llama 2 models, UL2, T5, EditScorer, CTC-Copy and GECToR. Ranking needed additional inference. Their oracle rows use gold references and are excluded. The 400M BART result is within half a point of the 7B Mistral result on CoNLL. That gap alone gives no basis to predict either model’s throughput.

### Prompted language models

The following rows share one protocol. **B** is the number of sentences supplied together in one request. Each optimized run uses a minimal-edit instruction, examples and an error taxonomy. The authors selected prompts and studied batch sizes on BEA development data, then evaluated on the test sets. The single-sentence Gemini row is their unoptimized control. [Karpo and Chernodub, §§3–5 and Table 3](https://aclanthology.org/2026.findings-emnlp.1049.pdf#page=9)

| Model | B | CoNLL-2014 test | BEA-2019 test |
|---|---:|---:|---:|
| Qwen3 8B | 5 | 71.74 / 35.83 / 59.76 | 72.14 / 58.21 / 68.84 |
| GPT-4.1 mini | 60 | 74.30 / 43.66 / 65.15 | 76.70 / 64.24 / 73.83 |
| Claude Sonnet 4.6 | 60 | 72.51 / 44.37 / 64.35 | 77.32 / 65.36 / 74.59 |
| Gemini 3 Flash | 30 | 70.48 / 49.31 / 64.91 | 74.94 / 68.98 / 73.67 |
| GPT-5.4 | 15 | 72.63 / 47.10 / 65.53 | 77.62 / 63.65 / 74.36 |
| Claude Opus 4.6 | 15 | 74.90 / 44.27 / 65.80 | 80.72 / 64.05 / 76.73 |
| Gemini 3.1 Pro, vanilla zero-shot | 1 | 45.94 / 60.81 / 48.30 | 53.32 / 73.81 / 56.45 |
| Gemini 3.1 Pro, optimized | 15 | 76.20 / 45.36 / **67.08** | 82.29 / 65.66 / **78.32** |

The joint intervention raised Gemini’s CoNLL precision by 30.26 points while sacrificing 15.45 recall points. It does not isolate a causal effect of batching. Waiting for 15 sentences before returning a suggestion would also change the interactive task. The study’s manual prompt sometimes wins on CoNLL, for example 66.04 for Opus. We use a consistent row selection across models.

### Results requiring a different comparison

- **Alternative references.** Türker and Eryiğit explicitly use alternative CoNLL annotations. Claude Sonnet 4.5 scores 67.05 with a minimal-edit instruction. That number cannot establish a tie with Gemini's 67.08 above. Under their neutral instruction Sonnet scores 66.09 JFLEG GLEU, falling to 63.82 under an explicit fluency instruction. [BEA 2026, §4 and Table 3](https://aclanthology.org/2026.bea-1.17.pdf#page=6)
- **Fluency.** Loem et al. report 69.25 JFLEG GLEU for text-davinci-003 with 64 demonstrations. Staruch et al. report 62.42 for their BEA-leading 27B Gemma. Different numbers of demonstrations, tokenization and random reference sampling limit comparisons. This metric rewards repairs and fluent rewrites. [BEA 2023, §4.2 and Figure 2](https://aclanthology.org/2023.bea-1.18.pdf#page=4) · [BEA 2025, Table 8](https://aclanthology.org/2025.bea-1.9.pdf#page=8)
- **ERRANT on CoNLL.** Labib et al. report 67.52 for fine-tuned GPT-4o, 62.87 for fine-tuned Llama 3.3 70B and 59.23 for zero-shot DeepSeek V3 671B. These use a different scorer from M². V3 provides no estimate for a later Flash model. We found no verified paper with a matched test score for DeepSeek 4.1 Flash 1214 or GPT-6 Luna. [May 2026 manuscript, §3 and Table 1](https://arxiv.org/pdf/2605.07635#page=5)

## Web prose and false alarms

The most instructive comparison holds predictions fixed and changes how the references are used. Flachs et al. fine-tuned GEC-Pseudodata on 4,729 CWEB development sentences. On the full 6,845-sentence test, **the same system scored 30.00 when averaging two individual annotator scores and 45.57 when scoring both references together.** Pooling these protocols would create a spurious 15.57-point performance difference. [Flachs et al., EMNLP 2020, Table 6](https://aclanthology.org/2020.emnlp-main.680.pdf#page=5) · [Appendix B, Table 9](https://aclanthology.org/2020.emnlp-main.680.pdf#page=11)

| CWEB protocol | Generic, 3,981 | Sponsored, 2,864 | Full, 6,845 |
|---|---:|---:|---:|
| GEC-Pseudodata, mean of annotator scores | 32.01 | 26.46 | 30.00 |
| GEC-Pseudodata, combined references | 48.33 | 40.39 | 45.57 |
| [Cao et al., Findings EMNLP 2021, Table 2](https://aclanthology.org/2021.findings-emnlp.419.pdf#page=4), contrastive GEC-PD, mean of annotator scores | 33.03 | 31.34 | — |
| [Qorib et al., Findings EMNLP 2024, Table 4](https://aclanthology.org/2024.findings-emnlp.997.pdf#page=5), MoECE-ST-Large, aggregation unclear | 43.06 | 27.48 | — |

A dash means the study gives no joint result. F₀.₅ is nonlinear, so the two domain scores cannot recover that missing result.

A newer experiment compared several methods under the same English ERRANT pipeline. The website component covers **generic sites alone**. The authors use the gec-metrics library. They give no separate per-annotator averages. Voting draws eight samples from one model and accepts an edit when it reaches the threshold selected on development data. For Qwen the generic website threshold required unanimity. [Goto, Sakai and Watanabe, BEA 2026, §§4–5 and Table 2](https://aclanthology.org/2026.bea-1.60.pdf#page=6)

| System | CWEB-G P / R / F₀.₅ | BEA test F₀.₅ | JFLEG GLEU |
|---|---:|---:|---:|
| GECToR BERT 0.1B | 45.6 / 28.9 / 40.8 | 70.0 | 55.3 |
| GECToR DeBERTa v3 0.4B | 56.1 / 28.3 / **46.9** | 73.9 | 58.9 |
| T5 0.8B | 45.0 / 47.4 / 45.4 | 73.4 | 59.6 |
| Fine-tuned Llama 2 7B, EPO greedy | 42.8 / 47.0 / 43.6 | 73.3 | 58.9 |
| Qwen3 8B, four-shot greedy | 36.0 / 53.5 / 38.5 | 56.3 | 58.9 |
| Qwen3 8B, four-shot voting | 42.0 / 46.8 / 42.9 | 68.7 | 59.8 |
| Gemma 2 9B, four-shot greedy | 29.4 / 63.9 / 33.0 | 59.5 | 62.6 |
| Gemma 2 9B, four-shot voting | 40.8 / 52.1 / 42.7 | 64.0 | 62.8 |

A practical alternative to repeated sampling is to adjust copying during decoding. For a fine-tuned prompted Qwen3 4B, lowering the repetition penalty from 1.00 to 0.97 increased BEA precision from 69.57 to 71.80 and lowered recall from 65.00 to 62.22. BEA F₀.₅ rose from 68.61 to 69.65 while JFLEG GLEU fell from 62.53 to 61.83. This is a sensitivity analysis. Any deployment threshold needs separate calibration. [Staruch and Graliński, October 2026 preprint, Table 8](https://arxiv.org/pdf/2610.41698#page=12)

For latency, the same authors’ December preprint uses the source as a speculative draft. On English Write & Improve 2024, Qwen3 8B reached **5.78× the baseline throughput at batch one** with a maximum draft of 30 tokens and minimum match of one. At batch 128 the same settings reached **0.87×**. A cheaper hosted configuration therefore depends on expected concurrency. The authors used an 80 GB A100. These ratios cannot determine cost on a smaller GPU. [Staruch and Graliński, December 2026 preprint, Table 15](https://arxiv.org/pdf/2612.01605#page=17) · [Device and serving evidence](Products.md#hosted-gpu-inference)

### How often does the system intervene unnecessarily?

**Edit counts.** On BEA test, the Llama 2 7B experiments in Liang et al. counted 1,441 overcorrections and 1,918 undercorrections after supervised fine-tuning. Edit-wise preference optimization reduced the first count to 1,111 and increased the second to 1,945. These are counts of edits across the corpus. One sentence may contain several. [Liang et al., §5.3 and Table 6](https://aclanthology.org/2025.coling-main.229.pdf#page=8)

**Span overlap.** On CWEB-G, Cao et al. found that 24.33% of gold edits had no overlapping proposal from contrastively trained GEC-PD and 45.74% of its proposals missed all gold spans. This implies 75.67% overlap recall and 54.26% overlap precision. An overlap can contain a wrong replacement or point at the wrong part of the phrase. The paper's exact correction recall on the same split was 23.15%. [Cao et al., §3.6 and Tables 2–3](https://aclanthology.org/2021.findings-emnlp.419.pdf#page=5)

**False positive rate.** Precision conditions on proposed edits. An editor also needs to know how often an acceptable expression attracts a suggestion. In an academic writing study, GPT-4o zero-shot had a reported expression-level false positive rate of 15.3% at 2.1 s per essay. GRACE-Agent reached 9.2% at 8.3 s. The denominator is correct expressions. The abstract describes 4,300 texts, while §4.1 mentions 860 essays and an 80/10/10 split. We use these figures only as a within-study trade-off. [Kong, 2026, Eq. 12 and §§4.1–4.6](https://doi.org/10.1007/s44443-026-00859-4)

For the desktop use case it is also worth timing the person. Vadehra et al. measured mean human correction times of 31.16 seconds per source sentence, 26.82 after GECToR and 27.46 after GEC-PD. Measuring accepted fixes, dismissed suggestions and total editing time on real documents could reveal whether an extra inference pass helps. [HCINLP 2025, Table 5](https://aclanthology.org/2025.hcinlp-1.15.pdf#page=7)

## Independent rescoring of paper predictions

Can the [local M² implementation](../bench/m2.py) reproduce published numbers? We retrieved six [released, already tokenized correction files](https://github.com/grammarly/pillars-of-gec/tree/1014de0bc90faddba0032acb5dec762c6c85d2e1/data/system_preds) from *Pillars of Grammatical Error Correction*. Each had exactly 1,312 rows. We verified the source order against the original CoNLL release and scored the submitted tokens unchanged. This tests the scorer independently of our text preparation. We did not rerun these models, so latency, peak memory and behavior on new text remain unknown.

Both the [Pillars evaluation file](https://github.com/grammarly/pillars-of-gec/tree/1014de0bc90faddba0032acb5dec762c6c85d2e1/data/evaluation_sets) and the [file selected by Karpo and Chernodub’s CoNLL configuration](https://github.com/katerynkarpo/llm-en-gec/blob/81fefecf6e5001442421bc81b0c00ad362ef13c9/configs/conll14_test.yaml) match the official two-annotator `noalt` file byte for byte. The SHA-256 digest is `07771f4653844f2732e1d93a5711181995ff2ae0828016a276ad1e7335c96085`. This check does not guarantee identical prediction tokenization in different pipelines.

**Matched**, **extra**, and **missed** are M² correction counts. The scorer chooses among the available references for each sentence as it accumulates scores. The total number of selected gold edits can therefore differ by system. **Changed** counts token-sequence changes on the same 136 sources with no annotated edit. A reference mismatch can still be valid English.

| Released system | Matched | Extra | Missed | Changed / 136 | P | R | Our F₀.₅ | Paper F₀.₅ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| GECToR-2024 | 1,218 | 407 | 1,508 | 8 | 74.95 | 44.68 | 66.01 | 66.0 |
| EditScorer | 1,025 | 280 | 1,576 | 6 | 78.54 | 39.41 | 65.53 | 65.5 |
| Chat-Llama-2 13B, fine-tuned | 1,173 | 349 | 1,419 | 10 | 77.07 | 45.25 | 67.57 | 67.9 |
| Seven-system vote | 1,217 | 237 | 1,447 | 4 | 83.70 | 45.68 | 71.76 | 71.8 |
| Vote with GRECO | 1,278 | 262 | 1,382 | 3 | 82.99 | 48.05 | 72.45 | 72.5 |
| Vote with GRECO and GPT-4 | 1,269 | 243 | 1,403 | 4 | 83.93 | 47.49 | **72.76** | **72.8** |

The CoNLL values for the seven-system vote and the GRECO plus GPT-4 combination reproduce the published 71.8 and 72.8 at one decimal place. The gap for the fine-tuned Llama file (67.57 versus 67.9) is larger than rounding can explain. The released artifact and scorer do not identify its cause. We preserve both values. The difference between the seven-way vote and GECToR illustrates the importance of counting extra edits. The seven-system vote produced 170 fewer extra edits while matching one fewer reference edit.

<details>
<summary>Reproduce the six comparisons from the grammar-checker directory</summary>

Use the project’s Python environment after [preparing the input data](../bench/data/README.md). Run the following in a Python session from `grammar-checker/`. The predictions stay in a temporary directory. The script downloads text from two pinned commits and checks the scorer dependencies against their recorded hashes.

```python
from hashlib import sha256
from pathlib import Path
import io, re, subprocess, sys, tarfile, tempfile
from urllib.request import urlopen
from bench.m2 import CHECKSUMS, PORT, RAW, conll_data, fetch

rev = "1014de0bc90faddba0032acb5dec762c6c85d2e1"
base = f"{RAW}/grammarly/pillars-of-gec/{rev}/data"
stems = [
    "single_systems/GECToR-2024",
    "single_systems/EditScorer",
    "single_systems/Chat-LLaMa-2-13B-FT",
    "ensemble_systems/ens_m7",
    "ensemble_systems/ens_m8_with_greco",
    "ensemble_systems/ens_m9_with_greco_and_gpt",
]


def read(url):
    with urlopen(url, timeout=60) as response:
        return response.read()


with tarfile.open(fileobj=io.BytesIO(conll_data()), mode="r:gz") as archive:
    gold = archive.extractfile(
        "conll14st-test-data/noalt/official-2014.combined.m2"
    ).read()
assert gold == read(f"{base}/evaluation_sets/nucle14-2a.m2")
karpo = "katerynkarpo/llm-en-gec/81fefecf6e5001442421bc81b0c00ad362ef13c9"
assert gold == read(f"{RAW}/{karpo}/data/conll-2014/conll14.test.m2")
print(sha256(gold).hexdigest())
rows = gold.decode().strip().split("\n\n")
src = [row.splitlines()[0][2:] for row in rows]
assert src == read(f"{base}/evaluation_sets/nucle14-2a.txt").decode().splitlines()
quiet = [i for i, row in enumerate(rows) if len(row.splitlines()) == 1]
assert (len(rows), len(quiet)) == (1312, 136)
with tempfile.TemporaryDirectory() as tmp:
    for name, digest in CHECKSUMS.items():
        Path(tmp, name).write_bytes(fetch(f"{RAW}/{PORT}/scripts/{name}", digest))
    Path(tmp, "gold").write_bytes(gold)
    for stem in stems:
        data = read(f"{base}/system_preds/{stem}___nucle14_2a.txt")
        pred = data.decode().splitlines()
        assert len(pred) == len(src)
        Path(tmp, "hyp").write_bytes(data)
        log = subprocess.check_output(
            [
                sys.executable,
                "-E",
                "-S",
                "-X",
                "utf8",
                "m2scorer.py",
                "-v",
                "hyp",
                "gold",
            ],
            cwd=tmp,
            text=True,
        )
        totals = re.findall(r"^(?:CORRECT|PROPOSED|GOLD) EDITS +: (\d+)$", log, re.M)
        hit, proposed, target = map(int, totals)
        print(
            stem,
            hit,
            proposed - hit,
            target - hit,
            sum(src[i] != pred[i] for i in quiet),
        )
        print(*log.splitlines()[-3:])
```

</details>
