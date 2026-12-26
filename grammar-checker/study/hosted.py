"""Batched low-latency English GEC with a single encoder or a shared edit lattice.

Run as python -m study.hosted .cache/study-gpu.json OUTPUT_DIR on CUDA.
The benchmark never reads gold targets or labels.
"""

import json
import math
import resource
import sys
import time
from pathlib import Path

import torch
from gec_tagger.modeling import Tagger
from huggingface_hub import snapshot_download
from transformers import AutoTokenizer

from study.editor import Policy, correct

PINS = {
    "electra-large": "bb4daaaea867b158686e7fce486fdba40c4ae2d8",
    "roberta-large": "394b9cff4c5f5b6527f0e44cd1d9bd8df31ed0e2",
    "deberta-v3-large": "560173a48818b07b39cdb9f1e70a72e869230146",
}
PROFILES = {
    "fast": (1, Policy(1, 0.40)),
    "ensemble": (3, Policy(3, 0.40)),
    "selective": (3, Policy(1, 0.72, True)),
}


def quantiles(data):
    return {
        f"p{p}": round(sorted(data)[math.ceil(len(data) * p / 100) - 1], 3)
        for p in (50, 95, 99)
    }


class Hosted:
    def __init__(self, device="cuda"):
        self.device = device
        self.members = []
        self.skips = 0

    def add(self, name):
        directory = snapshot_download(
            "scianek/gec-" + name,
            revision=PINS[name],
            allow_patterns=[
                "model.safetensors",
                "*token*json",
                "config.json",
                "*.model",
                "vocab.*",
                "merges.txt",
            ],
        )
        tokenizer = AutoTokenizer.from_pretrained(directory, add_prefix_space=True)
        model, load = Tagger.from_pretrained(directory, output_loading_info=True)
        if any(
            load.get(k)
            for k in (
                "missing_keys",
                "mismatched_keys",
                "unexpected_keys",
                "error_msgs",
            )
        ):
            raise RuntimeError(load)
        model.eval().to(device=self.device, dtype=torch.bfloat16)
        vocab = model.config.id2label
        if not self.members:
            self.labels = [vocab[i] for i in range(len(vocab) - 1)]
            assert self.labels[:2] == ["<OOV>", "$KEEP"]
        lookup = [model.config.label2id[label] for label in self.labels]
        assert sorted(lookup) == list(range(len(self.labels)))
        self.members.append(
            (model, tokenizer, torch.tensor(lookup, device=self.device))
        )
        print("Loaded", name, flush=True)

    def predict(self, batch):
        # Align the first subword from each vocabulary to one common word axis.
        # Pool edit probabilities by action name, never by raw label ID.
        votes = None
        skipped = set()
        for model, tokenizer, remap in self.members:
            x = tokenizer(
                batch,
                is_split_into_words=True,
                padding=True,
                truncation=True,
                max_length=512,
                return_tensors="pt",
            )
            offsets = []
            for i, words in enumerate(batch):
                ids = x.word_ids(i)
                first = [
                    j
                    for j, w in enumerate(ids)
                    if w is not None and (not j or ids[j - 1] != w)
                ]
                if (
                    [ids[j] for j in first] != list(range(len(words)))
                    or len(ids) >= 512
                    and len(first)
                    and first[-1] >= 510
                ):
                    skipped.add(i)
                    first = [0] * len(words)
                offsets.extend(i * len(ids) + j for j in first)
            h = model.bert(
                input_ids=x["input_ids"].to(self.device),
                attention_mask=x["attention_mask"].to(self.device),
            ).last_hidden_state
            # Project only word starts. The full sequence x 5002 head is wasteful for long BPE splits.
            h = h.flatten(0, 1).index_select(
                0, torch.tensor(offsets, device=self.device)
            )
            probs = model.label_proj_layer(h).float().softmax(-1).index_select(1, remap)
            votes = probs if votes is None else votes.add_(probs)
        self.skips += len(skipped)
        values, labels = votes.div_(len(self.members)).max(-1)
        flags = torch.nonzero(labels > 1).flatten()
        winners = torch.stack((flags, labels[flags], values[flags])).T.tolist()
        results = []
        offset = 0
        for i, words in enumerate(batch):
            results.append(
                []
                if i in skipped
                else [
                    (int(k) - offset, self.labels[int(label)], prob)
                    for k, label, prob in winners
                    if offset <= k < offset + len(words)
                ]
            )
            offset += len(words)
        return results

    @torch.inference_mode()
    def check(self, texts, policy, terms=()):
        return correct(texts, self.predict, policy, terms)


def measure(checker, policy, requests):
    for query in requests[:5]:
        checker.check(query, policy)
    samples = []
    for query in requests:
        torch.cuda.synchronize()
        start = time.perf_counter()
        checker.check(query, policy)
        torch.cuda.synchronize()
        samples.append(1000 * (time.perf_counter() - start))
    return dict(
        n=len(samples),
        mean=round(sum(samples) / len(samples), 3),
        **quantiles(samples),
        sequential_per_second=round(1000 * len(samples) / sum(samples), 3),
    )


def evaluate(service, name, data, path, profiles=PROFILES):
    n, policy = profiles[name]
    assert len(service.members) == n
    torch.cuda.reset_peak_memory_stats()
    rows = data["rows"]
    source = {r["id"]: r["text"] for r in rows}
    paragraphs = [[source[k] for k in group] for group in data["paragraphs"]]
    short = [[v] for k, v in source.items() if k.startswith("tech-")]
    report = {
        "gpu": torch.cuda.get_device_name(),
        "torch": str(torch.__version__),
        "dtype": "bf16",
        "models": dict(list(PINS.items())[:n]),
        "mode": name,
        "short_ms": measure(service, policy, short),
        "paragraph_ms": measure(service, policy, paragraphs),
        "peak_allocated_bytes": torch.cuda.max_memory_allocated(),
        "peak_reserved_bytes": torch.cuda.max_memory_reserved(),
        "free_device_bytes": torch.cuda.mem_get_info()[0],
        "total_device_bytes": torch.cuda.mem_get_info()[1],
        "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }
    print("Serving", json.dumps(report), flush=True)
    service.skips = 0
    start = time.perf_counter()
    ordered = sorted(rows, key=lambda r: len(r["text"]))
    with (path / (name + ".jsonl")).open("w") as stream:
        for i in range(0, len(rows), 32):
            batch = ordered[i : i + 32]
            outputs = service.check([r["text"] for r in batch], policy)
            for x, y in zip(batch, outputs, strict=True):
                print(json.dumps({"id": x["id"], "corrected": y}), file=stream)
    report.update(
        n=len(rows),
        offline_seconds=round(time.perf_counter() - start, 3),
        skipped_passes=service.skips,
    )
    (path / (name + ".json")).write_text(json.dumps(report, indent=2) + "\n")
    print("Complete", name, report["offline_seconds"], flush=True)


def run(data, path, callback=None):
    service = Hosted()
    path.mkdir(exist_ok=True)
    for name, (count, policy) in PROFILES.items():
        while len(service.members) < count:
            service.add(list(PINS)[len(service.members)])
        evaluate(service, name, data, path)
        if callback is not None:
            callback(service, name, policy)


if __name__ == "__main__":
    run(json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2]))
