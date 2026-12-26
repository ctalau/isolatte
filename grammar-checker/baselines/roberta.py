"""Research-only GECToR comparator. Run python -m baselines.roberta to download.

The upstream weights are restricted to non-commercial use. This module is
independent of the desktop checker. See RESEARCH.md for provenance.
"""

import hashlib
import re
import shutil
import tempfile
import urllib.request
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

CACHE = Path(__file__).resolve().parents[1] / ".cache" / "roberta"
URL = (
    "https://huggingface.co/Zaid-Hossain/gector-roberta-onnx/resolve/"
    "090bbffce6ebae66186313105b70242e3ee9252a/"
)
HASHES = {
    "labels.txt": "0d84b807cd4f76dc7c615fc3bb1573cf576e512892bf667e62a619a2fe693255",
    "tokenizer.json": "1696a937ecb1b60f8ac316fac8b101aab9f74b004a0b6b1e3717d21f2adc160b",
    "verb-form-vocab.txt": "5906804ec8a1acd8cbfc2918522bf429ce5edded8bbc46ffc2be861d280d3abf",
    "gector-int8.onnx": "92dda3a834b44def1802b417b2c55d5442caafeaabfdcfc15590cf698b7da987",
}
WORD = re.compile(r"\w+(?:[-'’]\w+)*|[^\w\s]")
CLITIC = re.compile(r"(?:n['’]t|['’](?:s|ll|re|ve|m|d))$", re.IGNORECASE)


def _digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download():
    print("Downloading non-commercial research weights from", URL)
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as d:
        for name, sha256 in HASHES.items():
            path = CACHE / name
            if path.exists() and _digest(path) == sha256:
                continue
            tmp = Path(d) / name
            with urllib.request.urlopen(URL + name, timeout=90) as src, tmp.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            if _digest(tmp) != sha256:
                raise ValueError(f"Unexpected digest for {name}")
            tmp.replace(path)


def _spans(text):
    for m in WORD.finditer(text):
        start, end = m.span()
        suffix = CLITIC.search(m.group())
        if suffix and suffix.start():
            yield start, start + suffix.start()
            start += suffix.start()
        yield start, end


def _joiner(word):
    return "" if word.startswith(("'", "’", "n't")) or word in ".,!?:;)]}" else " "


class Roberta:
    """Top-1 labels, zero KEEP bias, no probability floor, up to five passes."""

    def __init__(self):
        if any(not (CACHE / f).exists() for f in HASHES):
            raise FileNotFoundError("Run python -m baselines.roberta for non-commercial evaluation")
        self.labels = (CACHE / "labels.txt").read_text(encoding="utf-8").splitlines()
        self.tokenizer = Tokenizer.from_file(str(CACHE / "tokenizer.json"))
        self.tokenizer.no_padding()
        self.tokenizer.no_truncation()
        self.verbs = {}
        with (CACHE / "verb-form-vocab.txt").open(encoding="utf-8") as f:
            for line in f:
                forms, tags = line.strip().split(":")
                source, target = forms.split("_")
                self.verbs.setdefault((source, tags), target)
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        self.session = ort.InferenceSession(
            str(CACHE / "gector-int8.onnx"), opts, providers=["CPUExecutionProvider"]
        )

    def _transform(self, word, tag):
        if tag.startswith("$REPLACE_"):
            return tag.removeprefix("$REPLACE_")
        if tag.startswith("$TRANSFORM_VERB_"):
            return self.verbs.get((word, tag.removeprefix("$TRANSFORM_VERB_")), word)
        match tag:
            case "$TRANSFORM_AGREEMENT_PLURAL":
                return word + "s"
            case "$TRANSFORM_AGREEMENT_SINGULAR":
                return word.removesuffix("s")
            case "$TRANSFORM_CASE_LOWER":
                return word.lower()
            case "$TRANSFORM_CASE_UPPER":
                return word.upper()
            case "$TRANSFORM_CASE_CAPITAL":
                return word.capitalize()
            case "$TRANSFORM_CASE_CAPITAL_1":
                return word[0] + word[1:].capitalize()
            case "$TRANSFORM_SPLIT_HYPHEN":
                return word.replace("-", " ")
        return word

    def _logits(self, words):
        enc = self.tokenizer.encode(["$START", *words], is_pretokenized=True)
        if len(enc.ids) > 512:
            return None
        ids = np.array([enc.ids], dtype=np.int64)
        (logits,) = self.session.run(
            ["label_logits"], {"input_ids": ids, "attention_mask": np.ones_like(ids)}
        )
        # Score only the first BPE piece of each word, including $START.
        first = {}
        for i, index in enumerate(enc.word_ids):
            if index is not None:
                first.setdefault(index, i)
        return [logits[0, first[j]] for j in range(len(words) + 1)]

    def check(self, text):
        """One pass with calibrated edit gates applied by the caller."""
        spans = list(_spans(text))
        if not spans:
            return []
        words = [text[a:b] for a, b in spans]
        outputs = self._logits(words)
        if outputs is None:
            return []
        edits = []
        for i, scores in enumerate(outputs, start=-1):
            top = int(scores.argmax())
            if top < 2:
                continue
            prob = float(1 / np.exp(scores - scores[top]).sum())
            tag = self.labels[top]
            a, b = spans[max(i, 0)]
            word = words[i]
            if tag.startswith("$APPEND_"):
                extra = tag[8:]
                if i < 0:
                    b, new = a, extra + " "
                else:
                    a, new = b, _joiner(extra) + extra
            elif i < 0:
                continue
            elif tag == "$DELETE":
                new = ""
                if text[b : b + 1] == " " and (a == 0 or text[a - 1] == " "):
                    b += 1
                elif a and text[a - 1] == " ":
                    a -= 1
            elif tag.startswith("$MERGE_") and i + 1 < len(words):
                a, b = b, spans[i + 1][0]
                new = "-" if tag == "$MERGE_HYPHEN" else ""
            else:
                new = self._transform(word, tag)
                if "’" in word:
                    new = new.replace("'", "’")
            if text[a:b] != new:
                edits.append(
                    {
                        "start": a,
                        "end": b,
                        "replacement": new,
                        "rule": tag,
                        "message": f"Consider “{new.strip()}” here."
                        if new
                        else "Check this deletion.",
                        "confidence": round(prob, 5),
                    }
                )
        return edits

    def _pass(self, text):
        spans = list(_spans(text))
        if not spans:
            return text
        words = [text[a:b] for a, b in spans]
        logits = self._logits(words)
        if logits is None:
            return text
        tags = [self.labels[row.argmax()] for row in logits]
        if all(tag in ("$KEEP", "<OOV>") for tag in tags):
            return text

        # Leave gaps untouched except beside insertions, merges and deletions.
        out = []
        gap = None
        if tags[0].startswith("$APPEND_"):
            out.append(tags[0].removeprefix("$APPEND_"))
            gap = " "
        prev = spans[0][0]
        for (start, end), word, tag in zip(spans, words, tags[1:]):
            if tag != "$DELETE":
                replacement = self._transform(word, tag)
                if out:
                    space = text[prev:start] if gap is None else gap
                    if tag.startswith("$REPLACE_") and _joiner(word) != _joiner(replacement):
                        space = _joiner(replacement)
                    out.append(space)
                out.append(replacement)
                gap = None
                if tag.startswith("$APPEND_"):
                    extra = tag.removeprefix("$APPEND_")
                    out.append(_joiner(extra) + extra)
                    if extra in "([{":
                        gap = ""
                elif tag in ("$MERGE_HYPHEN", "$MERGE_SPACE"):
                    gap = "-" if tag == "$MERGE_HYPHEN" else ""
            prev = end
        return text[: spans[0][0]] + "".join(out) + text[prev:]

    def correct(self, text: str) -> str:
        seen = set()
        for _ in range(5):
            seen.add(text)
            text = self._pass(text)
            if text in seen:
                break
        return text


if __name__ == "__main__":
    download()
