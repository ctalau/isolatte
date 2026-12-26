"""Binary grammar detection with the upstream Kev API and serving temperatures.

Run in an isolated inference environment, with Kev's repository on PYTHONPATH.
"""

import argparse
import gc
import importlib.metadata
import json
from pathlib import Path
from time import perf_counter

REVISIONS = {
    "kev-0.8b": "bf75a6a8848ea6960ff2ed108d9ed44c2941174f",
    "kev-4b": "6cfce5c2fa4b4bd64026336ab649c5ca78857d52",
}
QUESTION = {
    "type": "noul",
    "instructions": "Does the English sentence contain a clear grammar, spelling or punctuation error?",
    "criteria": {
        "true": "The sentence needs a correction.",
        "false": "The sentence can be left unchanged. Ignore stylistic preferences.",
    },
}


def request(text):
    return {"state": {"sentence": text}, "questions": {"proofread": QUESTION}}


def evaluate(name, rows, out, batch_size):
    import torch
    from kev.api import SystemOneRequest, prepare_request, to_record
    from kev.checkpoint import Checkpoint, LoadOptions
    from kev.model import admit

    spec = f"jaredpalmer/{name}@{REVISIONS[name]}"
    print("Loading", spec, flush=True)
    ck = Checkpoint(spec)
    tok, model = ck.load("cuda", LoadOptions(dtype=torch.bfloat16))

    def encode(text):
        req = prepare_request(SystemOneRequest(**request(text)))
        record, meta = to_record(req)
        if meta[0]["keys"] != ["false", "true"]:
            raise ValueError("Unexpected Noul option order")
        return admit(model, tok, record)

    def predict(records):
        with torch.no_grad():
            logits = model.forward_batch(records)
            probs = torch.stack([row[0].float().softmax(-1)[1] for row in logits]).cpu().tolist()
        if any(not 0 <= p <= 1 for p in probs):
            raise ValueError("Invalid Noul probability")
        return probs

    encs = [encode(row["text"]) for row in rows]
    order = sorted(range(len(rows)), key=lambda i: len(encs[i]["ids"]))
    predict([encs[0]])
    start = perf_counter()
    for i in range(0, len(order), batch_size):
        indices = order[i : i + batch_size]
        probs = predict([encs[j] for j in indices])
        for j, p in zip(indices, probs, strict=True):
            print(json.dumps({"id": rows[j]["id"], "p": p, "model": name}), file=out)
        out.flush()
        if i % (batch_size * 20) == 0:
            print(name, i + len(indices), len(rows), flush=True)
    return {
        "model": spec,
        "base": ck.meta.base,
        "base_revision": ck.meta.base_revision,
        "temperature": model.head.temperature,
        "n": len(rows),
        "batch": batch_size,
        "inference_seconds": round(perf_counter() - start, 3),
    }


def main():
    import torch

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--models", nargs="+", choices=list(REVISIONS), default=["kev-0.8b"])
    parser.add_argument("--batch", type=int, default=16)
    args = parser.parse_args()
    rows = list(map(json.loads, args.source.read_text().splitlines()))
    if len({r["id"] for r in rows}) != len(rows) or any(set(r) != {"id", "text"} for r in rows):
        raise ValueError("Expected unique IDs and source text only")
    stats = {
        "device": torch.cuda.get_device_name(),
        "torch": torch.__version__,
        "dtype": "bf16",
        "runs": [],
        "versions": {
            k: importlib.metadata.version(k)
            for k in ("peft", "pydantic", "transformers", "accelerate", "huggingface_hub")
        },
    }
    with args.output.open("w") as out:
        for name in args.models:
            stats["runs"].append(evaluate(name, rows, out, args.batch))
            gc.collect()
            torch.cuda.empty_cache()
    print(json.dumps(stats), flush=True)


if __name__ == "__main__":
    main()
