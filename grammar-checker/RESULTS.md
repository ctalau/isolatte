# What the checker catches

Measured 26 December 2026 on Linux x86-64, AMD EPYC 9V74, a four-CPU quota and 16 GiB RAM. Python 3.12.14, ONNX Runtime 1.32.0, batch size one and two inference threads for the local neural engines. The only GPU job was the CoEdIT comparison.

**Recommendation.** Keep Desktop as the default. It produced 22 changes on 1,249 clean web sentences and handled ordinary agreement, spelling and number errors well in short examples. For personal, non-commercial review of technical writing, the two-model Review mode found nine more exact fixes in the 50-error holdout. It also changed 115 clean web sentences. A product that offers both behaviors should make deeper proofreading an explicit action.

## Evidence

The first four datasets total 4,179 inputs. An additional [technical holdout](results/technical.json) adds 100 and was run locally. Writer was used during development. Treat it as a diagnostic, particularly for repetition and spelling. Both short tests are original, deliberately balanced examples. CWEB is sampled natural web writing, CoNLL-2014 is learner essays and JFLEG contains fluency rewrites. The three public benchmark sets were used for evaluation, with separate development data for selecting the RoBERTa gate. Upstream models may have seen benchmark-related data. [Dataset documentation](bench/data/README.md)

Each pair below shows **errors fixed exactly / clean sentences changed**. Lower is better for the second count and for the CWEB alarm rate. Writer has 60 errors and 60 controls. Technical has 50 of each. CWEB alarms use only the 1,249 unanimously unchanged rows. The CWEB and JFLEG F0.5 columns use the local exact token-edit measure. The last three columns use the original CoNLL noalt annotations and a pinned port of the M² scorer. Precision, recall and F0.5 are on a 0–100 scale.

| System | Writer | Technical | CWEB alarms | CWEB F0.5 | JFLEG F0.5 | CoNLL P | CoNLL R | CoNLL F0.5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [Desktop](results/desktop.json) | 48 / 0 | 31 / 1 | 1.76% | 25.4 | 46.9 | 61.6 | 9.5 | [29.35](results/desktop-m2.json) |
| [Research¹](results/research.json) | 42 / 0 | 34 / 1 | 8.81% | 33.5 | 60.0 | 72.7 | 32.6 | [58.35](results/research-m2.json) |
| [Review¹](results/review.json) | 53 / 0 | 40 / 1 | 9.21% | 35.3 | 59.3 | 69.4 | 33.4 | [57.07](results/review-m2.json) |
| [Proofbird INT8](results/pb.json) | 40 / 1 | 24 / 0 | 0.40% | 26.5 | 35.9 | 69.7 | 5.6 | [21.26](results/pb-m2.json) |
| [OGrammar INT8](results/og.json) | 28 / 2 | 25 / 0 | 0.48% | 22.8 | 26.8 | 67.0 | 3.4 | [14.13](results/og-m2.json) |
| [Kotoshu CC](results/kotoshu.json) | 20 / 4 | 11 / 11 | 27.70% | 11.9 | 45.1 | 50.6 | 19.5 | [38.37](results/kotoshu-m2.json) |
| [Harper](results/harper.json) | 27 / 4 | 18 / 15 | 27.94% | 6.5 | 41.7 | 45.6 | 8.0 | [23.43](results/harper-m2.json) |
| [LanguageTool 6.8](results/languagetool.json) | 37 / 1 | 29 / 7 | 15.85% | 15.6 | 50.0 | 52.0 | 11.6 | [30.68](results/languagetool-m2.json) |
| [RoBERTa INT8¹](results/roberta.json) | 44 / 3 | 37 / 3 | 20.74% | 27.1 | 55.2 | 60.7 | 52.3 | [58.80](results/roberta-m2.json) |
| [CoEdIT-large¹](results/coedit.json) | 52 / 5 | – / – | 29.54% | 24.1 | 60.1 | 58.7 | 46.2 | [55.70](results/coedit-m2.json) |
| [Unchanged](results/noop.json) | 0 / 0 | – / – | 0.00% | 0.0 | 0.0 | 100.0 | 0.0 | [0.00](results/noop-m2.json) |

¹ Includes non-commercial weights. The ZIP only contains Desktop. The CoEdIT GPU job finished before the technical holdout was evaluated. Its row is a model comparison and does not measure the Grammarly product. M² assigns precision 100 to the empty prediction set by convention.

### Where quality comes from

* **Proofbird and rules.** We quantized the December 2026 Proofbird 2.5.2 weights locally. With a one-pass decoder the tagger alone corrected 24 of 50 technical errors. The Desktop combination reached 31, with one additional false alarm. Filtering Harper proved important. Its unrestricted top suggestions changed 15 of 50 clean technical sentences. On 1,000 CWEB-G development rows, only 8 of 311 Harper SpellCheck proposals matched annotated edits with our strict tokenizer. We restricted candidate shape, case and edit distance, and excluded many style rules. The guards cost recall on proper names and uncommon misspellings.
* **Broader coverage.** The 5,001-label RoBERTa control uses up to five passes and no confidence threshold. The one-pass Research version adds rule filtering and a 0.75 edit threshold. We evaluated eight cutoffs on 1,000 CWEB-G development sentences and all 754 JFLEG development sentences. At 0.75 the single-pass model alone reached local F0.5 of 41.1 and 57.3 respectively. A stricter 0.90 reduced clean web changes from 6.8% to 2.0% on development data, while JFLEG F0.5 fell to 49.9. [Threshold sweep](results/calibration.json)
* **Combining models.** Review keeps nearby changes from competing. It had the best technical results and CWEB edit F0.5 in this run. The raw RoBERTa control retained the best M² score and highest essay recall. There is no single winner across writing types.
* **Misses.** Desktop fixed only two of five examples in each of prepositions, verb form and tense in the technical holdout. On all CoNLL essays it recalled just 9.5% of annotated edits under M². Even Review only reached 33.4% recall. Both versions can flag quoted examples and propose alternate valid phrasings. For example, an intentional typo inside quotation marks can still be underlined. Review changes individually. Five cases per error class cannot establish reliable population rates.

### Typing cost

We measured persistent local processes separately from the concurrent throughput experiments. The test replays 499 individual character additions with a 30-line document already checked. It sends the entire growing text and reads the whole JSON result at each step. The warm writer column covers 120 complete short sentences. Peak memory is the maximum child-process resident set. The executable measurement uses the extracted ZIP.

| Worker | First reply | Writer p95 | Typing median | Typing p95 | Typing p99 | Peak RAM |
|---|---:|---:|---:|---:|---:|---:|
| [desktop](results/desktop-latency.json) | 2.05 s | 21.7 ms | 13.9 ms | 19.9 ms | 28.4 ms | 387 MiB |
| [research](results/research-latency.json) | 1.52 s | 32.3 ms | 17.3 ms | 30.5 ms | 46.7 ms | 410 MiB |
| [review](results/review-latency.json) | 3.44 s | 52.5 ms | 29.5 ms | 51.4 ms | 60.2 ms | 574 MiB |
| [linux](results/linux-latency.json) | 1.12 s | 18.0 ms | 13.9 ms | 24.5 ms | 50.1 ms | 393 MiB |

This measures computation and IPC. The Tk editor adds a 75 ms debounce and polls for completion every 25 ms. It delays an incomplete last word for about 600 ms. Pasting an entire document is a different workload. For example, the source Desktop process took 441 ms to check 30 lines from scratch. Very long sentences and UI layout can be slower. The [full procedure](bench/README.md) explains why per-corpus timings should not be used to rank tail latency across engines.

The [CoEdIT-large comparison](results/coedit-gpu.json) took 186 ms median and 262 ms p95 on the 120 short sentences, excluding network overhead. Batching the 4,179 inputs took 101 seconds. One RunPod Community RTX A4500 at $0.19/hour was terminated and verified absent after 342 seconds. Estimated compute cost was about $0.018.

## Can this match Word or Google Docs?

Low-latency, offline suggestions are viable. Current product parity remains unverified. A [published comparison](RESEARCH.md) used 400 CoNLL examples and November 2021 product builds with a different preprocessing and acceptance protocol. Comparing those numbers directly to this run would be misleading. A low aggregate false-alarm rate can also conceal a major cost to a particular writer. Review's 115 changes on clean web sentences deserve investigation before expanding its role.

For a new iteration, collect licensed edits for omitted articles, prepositions, tense and complements, with clean examples of the same constructions. Hold out entire documents. Train a small candidate scorer or additional insertion head, then require improved recall at a fixed clean-text alarm rate and measured typing budget. The [blinded export and import workflow](bench/README.md#current-product-comparison) supports a matched product evaluation with explicit product versions and settings.
