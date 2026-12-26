"""Generate two sets of spelling edits blind to correction keys."""

import json
import re
import sys
import time
from difflib import SequenceMatcher
from pathlib import Path

import torch
from transformers import AutoModelForMaskedLM, AutoTokenizer

from baselines.office import Hunspell


class Spell:
    def __init__(self):
        self.hun = Hunspell()
        self.tokenizer = AutoTokenizer.from_pretrained(".cache/mlm")
        self.model = AutoModelForMaskedLM.from_pretrained(".cache/mlm").eval()

    @torch.inference_mode()
    def contextual(self, text, edits):
        for e in edits:
            a, b = e["start"], e["end"]
            original = text[a:b]
            if not re.fullmatch("[a-z]{3,}|[A-Z][a-z]{2,}", original) or (
                a and original.istitle()
            ):
                continue
            masked = text[:a] + "[MASK]" + text[b:]
            tok = self.tokenizer(
                masked, return_tensors="pt", truncation=True, max_length=512
            )
            positions = (tok.input_ids[0] == self.tokenizer.mask_token_id).nonzero()
            if len(positions) != 1:
                continue
            logits = self.model(**tok).logits[0, positions.item()]
            probs, ids = logits.softmax(-1).topk(200)
            best = 0
            for prob, word in zip(
                probs.tolist(), self.tokenizer.convert_ids_to_tokens(ids.tolist())
            ):
                if prob < 0.0005 or not word.isalpha():
                    continue
                sim = SequenceMatcher(None, original.lower(), word).ratio()
                if sim < 0.65 or word == original.lower():
                    continue
                score = prob * sim**8 * (3 if word == e["replacement"].lower() else 1)
                if score > best:
                    best = score
                    target = word.title() if original.istitle() else word
            if best:
                yield dict(e, replacement=target)


if __name__ == "__main__":
    torch.set_num_threads(3)
    model = Spell()
    ct = "--ct" in sys.argv
    with Path(".cache/ct-spell.jsonl" if ct else ".cache/spell.jsonl").open("w") as out:
        for name in ["ct-selected"] if ct else ["paper-input", "cweb-all"]:
            for line in Path(".cache/" + name + ".jsonl").read_text().splitlines():
                row = json.loads(line)
                start = time.perf_counter()
                raw = model.hun.check(row["text"])
                mid = time.perf_counter()
                ctx = list(model.contextual(row["text"], raw))
                print(
                    json.dumps(
                        {
                            "id": row["id"],
                            "raw": raw,
                            "ctx": ctx,
                            "hun_ms": (mid - start) * 1000,
                            "ctx_ms": (time.perf_counter() - start) * 1000,
                        }
                    ),
                    file=out,
                )
