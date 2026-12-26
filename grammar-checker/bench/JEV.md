# Jev 1.16 sentence decisions

On 26 December 2026 we ran [TypeSafe's 16 December release](https://typesafe.ai/blog/jev-1-16) through [OpenRouter](https://openrouter.ai/typesafe/jev-1.16). This measures the hosted service. The test makes no claim about offline inference speed or redistribution rights.

## What was measured

[The runner](jev.py) asks exactly the same binary question as [Bekko](decision.mjs). Each request has a single sentence in the structured state and one typed `noul` question. No correction candidates, IDs, category hints, judgments or references go into the request.

> Does the English sentence contain a clear grammar, spelling or punctuation error?

- **True** means “The sentence needs a correction.”
- **False** means “The sentence can be left unchanged. Ignore stylistic preferences.”

The [Decisions API](https://openrouter.ai/docs/guides/features/decisions) returns a probability. A score of at least 0.5 flags the sentence. We used one fixed threshold without calibration on these inputs. The target is a sentence that all annotators changed. We omit ambiguous inputs from the binary metrics when some annotators left the text intact and others changed it. Fluency edits in JFLEG can include stylistic preferences that this question tells the model to ignore. The test measures neither which word Jev would highlight nor which correction it would choose.

## Results

The model flagged 48 of 50 erroneous technical sentences and left all 50 controls alone. It missed [tech-065](../EXAMPLES.md#tech-065) at 0.43 and [tech-075](../EXAMPLES.md#tech-075) at 0.40. On the common 2,000-sentence CWEB sample it flagged **172 of 279** unanimously edited inputs and **93 of 1,249** unanimously unchanged inputs. The 472 mixed cases still incurred inference cost. See [the complete decision comparison](../TABLES.md) and [machine-readable scores](../results/outcomes.json).

The API returned 4,279 answers in 4,279 attempts. It charged **USD 0.030884217** for 1,470,677 input and 85,580 unbilled output tokens. After a single 326 ms probe, the other 4,278 requests took 149 ms median and 229 ms p95 with up to ten concurrent requests. These times include HTTP round trips. Token counts include decision framing and instructions.

## Reproduction and spend guard

**These commands can send text externally and incur costs.** Use only approved public evaluation inputs. Prepare the five [evaluation sets](data/README.md) in the project environment, install `requests==2.34.2`, and supply `OPENROUTER_API_KEY` through the environment.

```sh
python -m bench.jev --probe --spend 0.20
python -m bench.jev --workers 10 --spend 0.20
python -m pytest -q tests/test_jev.py
```

The first command checks the live model slug and price, then calls the first writer case. The second reuses that response and runs the rest. The Linux runner reserves a conservative amount for every attempt using the JSON payload's byte count plus 1,024 tokens for provider framing. It locks `.cache/jev/ledger.jsonl` and refuses to exceed a cumulative USD 0.20 reservation. Failed attempts retain their reservations. Run the same command after an interruption to reuse completed responses. Clearing this directory resets the guard. The separate output file `.cache/jev.jsonl` contains only case IDs, probabilities and elapsed milliseconds.

The provider filter requires TypeSafe with zero completion and per-request fees. [TypeSafe lists](https://help.typesafe.ai/articles/5187202169-how-much-does-jev-cost) an introductory USD 0.021 per million input tokens through 31 December 2026 UTC, then USD 0.042. The runner stops if the published rate or canonical model changes. The [usage summary](../results/jev-usage.json) records the returned model ID, token counts, actual OpenRouter charges and HTTP wall times including network overhead. Except for the initial probe, requests used a pool of ten workers with persistent connections. The reported percentiles describe concurrent traffic.
