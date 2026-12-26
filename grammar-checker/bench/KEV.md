# Kev 1.0 detection experiment

[Jared Palmer’s Kev](https://github.com/jaredpalmer/kev/tree/d65de5ccbbee0e19db341bc7b1dcf2b8aca55784) is an Apache-2.0 family of typed decision models that implement the System One interface. It combines a causal Qwen backbone with a head that scores options in a single forward pass. The small releases provide LoRA adapters. The backbone must be downloaded too. See the [release](https://github.com/jaredpalmer/kev/releases/tag/kev-1.0), [0.8B model card](https://huggingface.co/jaredpalmer/kev-0.8b) and [4B model card](https://huggingface.co/jaredpalmer/kev-4b).

The open implementation and [TypeSafe Jev](JEV.md) share an API design. They have separate weights and training. Neither model supplies arbitrary replacement text in this test. Each sees only a source sentence, one binary question and the same two meanings of true and false. [The question](kev_probe.py) matches Jev and Bekko. We use 0.5 as the fixed threshold and retain the checkpoints' published temperatures. Compare the detection table in [the appendix](../TABLES.md#decision-models) to other sentence decisions. ERRANT span detection requires more information.

## Reproduction

Prepare [the inputs](data/README.md) in the main project environment. The following export includes all 4,279 benchmark inputs for the decision comparison and strips references and categories.

```sh
mkdir -p .cache
python -m bench.run external --export .cache/kev-input.jsonl
python - <<'PY'
import json
from pathlib import Path
with Path(".cache/kev-input.jsonl").open("a") as out:
    for row in map(json.loads, Path("bench/data/technical.jsonl").read_text().splitlines()):
        print(json.dumps({"id": row["id"], "text": row["text"]}), file=out)
PY
```

[The GPU probe](kev_probe.py) uses the upstream `kev.api`, `kev.model` and `kev.checkpoint` files at the pinned Git commit. The project on PyPI named `kev` is unrelated. Set up an isolated CUDA worker with PyTorch, copy only the probe and source inputs, and put the Kev package on its Python path. The equivalent upstream checkout commands are below. No provider token is needed on the inference host.

```sh
git clone https://github.com/jaredpalmer/kev kev-source
git -C kev-source checkout --detach d65de5ccbbee0e19db341bc7b1dcf2b8aca55784
python -m pip install transformers==5.17.0 peft==0.21.0 accelerate==1.15.0 'pydantic>=2.9,<3' sentencepiece protobuf
PYTHONPATH=kev-source python kev_probe.py kev-input.jsonl kev-raw.jsonl --models kev-0.8b kev-4b
```

Recover `kev-raw.jsonl` under `.cache/` and the final JSON log line under `results/kev-gpu.json`. Score with `python -m bench.outcomes`. The loader resolves each base at the revision recorded by its adapter. Input rows are sorted by encoded length and restored by ID in the scorer. We call the upstream batch forward path with BF16 weights and apply softmax to the two logits. No state was intentionally truncated. Batch timings measure throughput after one warm-up, excluding preparation and downloads. They cannot establish latency for a single keystroke or CPU suitability.

## Run record

On 26 December 2026 both models completed 4,279 decisions each on one RunPod Community RTX A4000 with 16 GB VRAM. We used PyTorch 2.6.0 with CUDA 12.4, Python 3.11, BF16 and batches of 16, without optional optimized Triton kernels. The [GPU results](../results/kev-gpu.json) record the exact revisions, temperatures and package versions. After warm-up, the 0.8B model took 36.258 seconds for the entire corpus and the 4B model took 116.078 seconds.

The successful worker was live for 341 seconds at USD 0.17/hour. An earlier Community RTX 4090 worker failed CUDA initialization and produced no predictions. Its 178 seconds at USD 0.34/hour are included in the [cost estimate](../RESULTS.md#latency-and-cost). We terminated both workers and checked that neither remained on the account.
