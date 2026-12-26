"""Single-pass English GECToR. Emit edits against the original buffer."""

import json
import re
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from .edits import select

WORD = re.compile(r"\w+(?:['’]\w+)*|[^\w\s]")
BUNDLE = Path(__file__).resolve().parents[1] / ".cache"


def _guards(folder):
    data = json.loads((folder / "gector-guards.json").read_text())["guards"]
    suffixes, blocked = [], {}
    for rule in data:
        if rule["type"] == "suffix_redirect":
            suffixes.append(
                (
                    rule["from"],
                    rule["to"],
                    rule.get("strip", ""),
                    tuple(rule["suffixes"].split("|")),
                    set(rule.get("words", "").split("|")),
                )
            )
        elif rule["type"] in ("block_replace", "redirect_replace"):
            blocked[rule["from"], rule["to"]] = set(rule.get("whenPrevIs", "").split("|"))
    return suffixes, blocked


class Tagger:
    def __init__(self, name="pb", *, fp32=False, folder=None, threads=2):
        folder = Path(folder) if folder else BUNDLE / name
        if not (folder / "config.json").exists():
            raise FileNotFoundError(f"Prepare the model with python -m checker.setup {name}")
        config = json.loads((folder / "config.json").read_text())
        self.labels = [config["id2label"][str(i)] for i in range(len(config["id2label"]))]
        self.threshold = json.loads((folder / "gector-meta.json").read_text())["defaults"][
            "min_error_prob"
        ]
        self.strip = name == "og"
        self.suffixes, self.blocked = _guards(folder)
        self.verbs = {}
        with (folder / "verb-form-vocab.txt").open(encoding="utf-8") as vocab:
            for line in vocab:
                words, tags = line.strip().split(":")
                before, after = words.split("_")
                self.verbs[before + "_" + tags] = after
        self.tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads
        opts.inter_op_num_threads = 1
        opts.add_session_config_entry("session.intra_op.allow_spinning", "0")
        self.session = ort.InferenceSession(
            str(folder / ("model.onnx" if fp32 else "model.int8.onnx")),
            opts,
            providers=["CPUExecutionProvider"],
        )

    def _predict(self, words):
        encoding = self.tokenizer.encode(words, is_pretokenized=True)
        if len(encoding.ids) > 512:
            return
        ids = np.asarray([encoding.ids], dtype=np.int64)
        scores, errors = self.session.run(
            ["logits_labels", "logits_d"], {"input_ids": ids, "attention_mask": np.ones_like(ids)}
        )
        # Both published bundles put $INCORRECT at 1 and $KEEP at 0.
        threshold = self.threshold
        if (errors[0, :, 1] - errors[0, :, 0]).max() < np.log(threshold / (1 - threshold)):
            return
        prev = None
        for t, i in enumerate(encoding.word_ids):
            if i is None or i == prev:
                continue
            prev = i
            logits = scores[0, t]
            label = int(logits.argmax())
            if label == 0:
                continue
            prob = float(1 / np.exp(logits - logits[label]).sum())
            if prob >= threshold:
                yield i, self.labels[label], prob

    def _replace(self, word, label):
        if label.startswith("$REPLACE_"):
            return label[9:]
        if label.startswith("$TRANSFORM_VERB_"):
            new = self.verbs.get(word.lower() + "_" + label[16:], word)
            return new.capitalize() if word.istitle() else new
        if label.startswith("$TRANSFORM_SUF_"):
            old, new = label[15:].split("_", 1)
            if not word.endswith(old):
                return word
            stem = word[: len(word) - len(old)]
            for source, target, strip, endings, exceptions in self.suffixes:
                if (
                    new == source
                    and stem.lower().endswith(endings)
                    and stem.lower() not in exceptions
                ):
                    return stem[: len(stem) - len(strip)] + target
            return stem + new
        if label == "$TRANSFORM_CASE_CAPITAL":
            return word.capitalize()
        if label == "$TRANSFORM_CASE_UPPER":
            return word.upper()
        return word

    def check(self, text):
        spans = list(WORD.finditer(text))
        if self.strip and spans and spans[-1].group() in ".?!":
            spans.pop()
        if not spans:
            return []
        words = [s.group().replace("’", "'") for s in spans]
        edits = []
        for i, label, prob in self._predict(words):
            start, end = spans[i].span()
            word = words[i]
            prev = words[i - 1].lower() if i else ""
            nxt = words[i + 1].lower() if i + 1 < len(words) else ""
            if label == "$DELETE":
                if word.lower() in ("that", "had") or word.isnumeric():
                    continue
                if word.lower() not in (prev, nxt, "more", "most"):
                    continue
                new = ""
                if text[end : end + 1] == " ":
                    end += 1
                elif start and text[start - 1] == " ":
                    start -= 1
            elif label.startswith("$APPEND_"):
                start, new = end, " " + label[8:]
            else:
                new = self._replace(word, label)
                block = self.blocked.get((word.lower(), new.lower()))
                if block and ("" in block or prev in block):
                    continue
                if word.lower() in ("too", "then") and (not nxt or not nxt.isalpha()):
                    continue
                if "’" in text[start:end]:
                    new = new.replace("'", "’")
            edits.append(
                {
                    "start": start,
                    "end": end,
                    "replacement": new,
                    "rule": label,
                    "message": f"Consider “{new.strip()}” here." if new else "Remove this word.",
                    "confidence": round(prob, 4),
                }
            )
        return select(text, edits)
