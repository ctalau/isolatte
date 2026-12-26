"""Kotoshu grammar-en-cc v0.2.0, local English neural tagger without rules.

Run `python -m baselines.kotoshu` for the pinned 130 MB download. Test with
`python -m doctest baselines/kotoshu.py`. The Apache-2.0 model card specifies
four rounds. We use the benchmark CLI's 0.5 confidence threshold because the
card does not specify one. This is a local evaluation, not an M² reproduction.

https://huggingface.co/kotoshu/grammar-en-cc/tree/39459823b2353715a30e2a2ed660e64c79e1535b
https://github.com/kotoshu/kotoshu/tree/049e7e7d0a4ad450c5761d28ce7ecce92715f316
See scripts/grammar_gector_decode.rb and lib/kotoshu/grammar/{byte_bpe,
gector_decoder,tagger}.rb. No prefix_space marker, no initial $START word.

>>> model = Kotoshu()
>>> model.correct("")
''
>>> encoded = model.tokenizer.encode(["They", "was", "late"], is_pretokenized=True)
>>> encoded.ids, encoded.word_ids
([0, 1213, 7325, 19593, 2], [None, 0, 1, 2, None])
>>> model.correct("She were running.")
'She was running.'
>>> model.correct("The cat is on the mat.")
'The cat is on the mat.'
"""

# Decoder adapted from Kotoshu, BSD 2-Clause License
# Copyright (c) 2025-2026, Kotoshu contributors
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

import hashlib
import json
import re
import tempfile
from pathlib import Path
from urllib.request import urlopen

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer, models, pre_tokenizers, processors

CACHE = Path(__file__).resolve().parents[1] / ".cache" / "kotoshu"
URL = (
    "https://huggingface.co/kotoshu/grammar-en-cc/resolve/39459823b2353715a30e2a2ed660e64c79e1535b/"
)
HASHES = {
    "gec-tagger.int8.onnx": "f792726053ded2024ad2a0450548ec2943abfd9e304862b1b3baede6242306db",
    "labels.json": "6ac3bde2bef53180187c756f937fe9c8c9c71d03569c92b23f4ca6e5a2482cee",
    "vocab.json": "9e7f63c2d15d666b52e21d250d2e513b87c9b713cfa6987a82ed89e5e6e50655",
    "merges.txt": "1ce1664773c50f3e0cc8842619a93edc4624525b728b188a9e0be33b7726adc5",
}


def _digest(stream, output=None):
    digest = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        digest.update(chunk)
        if output is not None:
            output.write(chunk)
    return digest.hexdigest()


def download():
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        for name, expected in HASHES.items():
            dest = CACHE / name
            if dest.exists():
                with dest.open("rb") as src:
                    if _digest(src) == expected:
                        continue
            path = Path(tmp) / name
            with urlopen(URL + name, timeout=90) as src, path.open("wb") as target:
                if _digest(src, target) != expected:
                    raise ValueError(f"Unexpected digest for {name}")
            path.replace(dest)


def _apply(words, index, label):
    """Apply one prediction to a list in place.

    >>> words = ["try", "some", "thing", "please"]
    >>> _apply(words, 3, "$DELETE")
    >>> _apply(words, 1, "$MERGE_something")
    >>> _apply(words, 0, "$APPEND_to do")
    >>> words
    ['try', 'to', 'do', 'something']
    """
    operation, _, value = label.partition("_")
    word = words[index]
    if operation == "$REPLACE":
        words[index] = value
    elif operation == "$APPEND":
        words[index + 1 : index + 1] = value.split()
    elif operation == "$MERGE" and index + 1 < len(words):
        words[index : index + 2] = [value]
    elif label == "$DELETE":
        del words[index]
    elif label == "$TRANSFORM_CASE_LOWER":
        words[index] = word.lower()
    elif label == "$TRANSFORM_CASE_CAPITALIZE":
        words[index] = word.capitalize()
    elif label == "$TRANSFORM_VERB_ING":
        base = word.lower()
        if base.endswith("e") and not base.endswith("ee"):
            base = base[:-1]
        elif len(base) <= 4 and re.search(r"[aeiou][bcdfgklmnprstvz]$", base):
            base += base[-1]
        words[index] = base + "ing"


class Kotoshu:
    def __init__(self):
        if any(not (CACHE / f).is_file() for f in HASHES):
            raise FileNotFoundError("Run python -m baselines.kotoshu first")
        self.labels = json.loads((CACHE / "labels.json").read_text(encoding="utf-8"))
        self.tokenizer = Tokenizer(
            models.BPE.from_file(str(CACHE / "vocab.json"), str(CACHE / "merges.txt"))
        )
        self.tokenizer.pre_tokenizer = pre_tokenizers.ByteLevel(
            add_prefix_space=False, use_regex=False
        )
        self.tokenizer.post_processor = processors.TemplateProcessing(
            single="<s> $A </s>", special_tokens=[("<s>", 0), ("</s>", 2)]
        )
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        self.session = ort.InferenceSession(
            str(CACHE / "gec-tagger.int8.onnx"), opts, providers=["CPUExecutionProvider"]
        )

    def _predict(self, words):
        encoding = self.tokenizer.encode(words, is_pretokenized=True)
        ids = np.asarray([encoding.ids[:512]], dtype=np.int64)
        (logits,) = self.session.run(
            ["logits"], {"input_ids": ids, "attention_mask": np.ones_like(ids)}
        )
        # The first piece of each word supplies the label. KEEP is ID zero.
        previous = None
        for index, row in zip(encoding.word_ids, logits[0]):
            if index is None or index == previous:
                continue
            previous = index
            best = row.argmax()
            if best:
                probability = 1.0 / np.exp(row.astype(np.float64) - row[best]).sum()
                if round(float(probability), 4) >= 0.5:
                    yield index, self.labels[str(best)]

    def correct(self, text: str) -> str:
        # The benchmark CLI uses whitespace tokenization. Preserve the original
        # input on no-op passes rather than flagging whitespace normalization.
        original = text.split()
        words = original.copy()
        for _ in range(4):
            if not words:
                break
            findings = list(self._predict(words))
            if not findings:
                break
            for index, label in reversed(findings):
                _apply(words, index, label)
        return text if words == original else " ".join(words)


if __name__ == "__main__":
    download()
