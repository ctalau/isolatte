"""Price scenarios only. No paid API request or private credentials."""

import json
from hashlib import sha256
from pathlib import Path
from statistics import mean
from urllib.request import urlopen

from tokenizers import Tokenizer

from bench.paragraphs import paragraphs
from bench.run import latency

ROOT = Path("study/results")
TOKENIZER = "https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214/resolve/1589ebaad349c28fa53ee02584ff0b48c1728522/tokenizer.json"
DIGEST = "c90dfa01249db1be4245780a052ede752e1361c612ac6d08e2bdada7d599476b"
TARIFF = "https://api-docs.deepseek.com/quick_start/pricing/"
PROMPT = (
    "Correct only clear errors in grammar, spelling and punctuation. Preserve formatting, "
    "technical terms, tone and meaning. Return the corrected English paragraph alone. "
    "If no correction is needed, copy it exactly.\n\n"
)


def scenarios(rate, n, prefix):
    # Per million tokens. Off-peak rates are half the peak prices.
    rows = {}
    for period, m in [("peak", 1.0), ("off_peak", 0.5)]:
        for label, request, completion in [
            ("rewrite", (n + prefix) * 0.30, n),
            ("cached_prefix", n * 0.30 + prefix * 0.006, n),
            ("cached_input", (n + prefix) * 0.006, n),
            ("edits16", n * 0.30 + prefix * 0.006, 16),
        ]:
            price = m * (request + completion * 1.20) / 1e6
            rows[period + "_" + label] = {
                "api_usd_per_1000": price * 1000,
                "gpu_equal_average_requests_per_second": rate / 3600 / price,
            }
    return rows


def cost(rate=0.16):
    path = Path(".cache/ds-tokenizer.json")
    if not path.exists():
        path.write_bytes(urlopen(TOKENIZER, timeout=60).read())
    if sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("Unexpected tokenizer bytes")
    tok = Tokenizer.from_file(str(path))
    data = paragraphs()
    sizes = [len(tok.encode(p["text"], add_special_tokens=False).ids) for p in data]
    prefix = len(tok.encode(PROMPT, add_special_tokens=False).ids)
    return {
        "reference": TARIFF,
        "tokenizer": TOKENIZER,
        "paragraphs": len(data),
        "total_content_tokens": sum(sizes),
        "mean_content_tokens": mean(sizes),
        "mean_words": mean(len(p["text"].split()) for p in data),
        "prompt_tokens": prefix,
        "prompt": PROMPT,
        "usd_per_gpu_hour": rate,
        "scenarios": scenarios(rate, mean(sizes), prefix),
        "gpu_usd_per_1000_by_average_requests_per_second": {
            str(r): rate * 1000 / 3600 / r
            for r in (0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 40, 60)
        },
    }


def summarize(mode):
    from bench.run import load_predictions

    data = paragraphs()
    path = Path(".cache/net-" + mode + ".json")
    report = json.loads(Path(".cache/study-" + mode + ".json").read_text())
    if path.exists():
        responses = json.loads(path.read_text())
        if [row[0] for row in responses] != list(range(0, 245, 5)):
            raise ValueError("Network trial coverage differs")
        offline = load_predictions(Path(".cache/study-" + mode + ".jsonl"))
        paired = [
            (offline[k], out)
            for i, _, outputs in responses
            for k, out in zip(data[i]["sentence_ids"], outputs, strict=True)
        ]
        report["network"] = dict(
            n=len(responses),
            sentences=len(paired),
            differences_vs_offline=sum(old != new for old, new in paired),
            **latency([r[1] for r in responses]),
        )
    return report


if __name__ == "__main__":
    ROOT.mkdir(exist_ok=True)
    (ROOT / "cost.json").write_text(json.dumps(cost(), indent=2) + "\n")
    for mode in ("fast", "ensemble", "selective", "guard", "web"):
        if Path(".cache/study-" + mode + ".json").exists():
            (ROOT / (mode + "-service.json")).write_text(
                json.dumps(summarize(mode), indent=2) + "\n"
            )
