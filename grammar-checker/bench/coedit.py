"""One-shot GPU evaluation. Input is a JSONL file of public id/text pairs."""

import json
import sys
import time
from pathlib import Path

MODEL = "grammarly/coedit-large"
REVISION = "5637bcdf9d8d4419f97c8cfea36f7d35c79232b6"
PREFIX = "Fix grammatical errors in this sentence: "


def run(input_path, output_path):
    import torch
    import transformers
    from transformers import AutoTokenizer, T5ForConditionalGeneration

    tokenizer = AutoTokenizer.from_pretrained(MODEL, revision=REVISION)
    model = (
        T5ForConditionalGeneration.from_pretrained(
            MODEL, revision=REVISION, torch_dtype=torch.bfloat16, use_safetensors=True
        )
        .eval()
        .cuda()
    )
    rows = [json.loads(line) for line in Path(input_path).read_text().splitlines()]
    stats = {
        "gpu": torch.cuda.get_device_name(),
        "torch": torch.__version__,
        "transformers": transformers.__version__,
        "revision": REVISION,
        "count": len(rows),
    }
    results = {}

    @torch.inference_mode()
    def correct(batch):
        x = tokenizer([PREFIX + r["text"] for r in batch], padding=True, return_tensors="pt").to(
            "cuda"
        )
        tokens = model.generate(**x, max_new_tokens=256, num_beams=1, do_sample=False)
        return tokenizer.batch_decode(tokens, skip_special_tokens=True)

    # Batch-one inference latency separately from the throughput run.
    sample = rows[:120]
    correct(sample[:1])
    elapsed = []
    for row in sample:
        start = time.perf_counter()
        correct([row])
        elapsed.append(1000 * (time.perf_counter() - start))
    stats.update(sample=len(sample), p50_ms=sorted(elapsed)[59], p95_ms=sorted(elapsed)[113])
    start = time.perf_counter()
    ordered = sorted(rows, key=lambda x: len(x["text"]))
    for offset in range(0, len(rows), 32):
        batch = ordered[offset : offset + 32]
        for r, prediction in zip(batch, correct(batch), strict=True):
            results[r["id"]] = prediction
        if offset % 320 == 0:
            print(offset, "done", flush=True)
    stats["batch_seconds"] = time.perf_counter() - start
    Path(output_path).write_text(
        "".join(json.dumps({"id": r["id"], "corrected": results[r["id"]]}) + "\n" for r in rows)
    )
    print(json.dumps(stats), flush=True)


if __name__ == "__main__":
    run(*sys.argv[1:])
