"""Run a resident CPU worker, with optional review on the same weights."""

import json
import sys
from pathlib import Path

import numpy as np
import onnxruntime as rt
from tokenizers import Tokenizer

from study.editor import Policy, correct

SMALL = "distilbert-base-cased"
PROFILES = {
    "quiet": (SMALL, Policy(1, 0)),
    "assist": (SMALL, Policy(1, 0)),
    "live": (SMALL, Policy(1, 0.75, True)),
    "compact": (SMALL, Policy(3, 0.40)),
    "base": ("bert-base-cased", Policy(3, 0.40)),
}


class Desktop:
    def __init__(self, mode="live", terms=()):
        name, self.policy = PROFILES[mode]
        self.terms = terms
        self.gate = None
        self.assist = mode == "assist"
        if mode in {"quiet", "assist"}:
            from study.calibration import SAVE

            self.gate = json.loads(SAVE.read_text())
            if self.assist:
                # A fixed edit-level cutoff in place of Quiet's per-sentence limit.
                self.gate["threshold"] = float(np.log(0.25 / 0.75))
        path = Path(".cache/int8-" + name)
        self.tokenizer = Tokenizer.from_file(str(path / "tokenizer.json"))
        self.tokenizer.no_padding()
        self.tokenizer.no_truncation()
        self.labels = json.loads((path / "config.json").read_text())["id2label"]
        opts = rt.SessionOptions()
        opts.intra_op_num_threads = 2
        opts.inter_op_num_threads = 1
        opts.enable_cpu_mem_arena = False
        opts.add_session_config_entry("session.intra_op.allow_spinning", "0")
        self.session = rt.InferenceSession(
            str(path / "model.onnx"), opts, providers=["CPUExecutionProvider"]
        )
        self.skips = 0

    def predict(self, batch, *, raw=False):
        for words in batch:
            x = self.tokenizer.encode(words, is_pretokenized=True)
            if len(x.ids) > 512:
                self.skips += 1
                yield []
                continue
            ids = np.asarray([x.ids], dtype=np.int64)
            logits = self.session.run(
                ["logits_labels"],
                {"input_ids": ids, "attention_mask": np.ones_like(ids)},
            )[0][0]
            prev, edits = None, []
            for t, i in enumerate(x.word_ids):
                if i is None or i == prev:
                    continue
                prev = i
                row = logits[t]
                label = int(row.argmax())
                if label > 1:
                    edits.append(
                        (
                            i,
                            self.labels[str(label)],
                            float(1 / np.exp(row - row[label]).sum()),
                        )
                    )
            if self.gate is not None and not raw:
                from study.calibration import filter_edits

                edits = filter_edits(words[1:], edits, self.gate)
            yield edits

    def review(self, text):
        # Use Compact decoding on DistilBERT or the equivalent Base policy on BERT.
        from functools import partial

        return correct(
            [text], partial(self.predict, raw=True), PROFILES["compact"][1], self.terms
        )[0]

    def __call__(self, text):
        fixed = correct([text], self.predict, self.policy, self.terms)[0]
        if self.assist and fixed == text:
            from checker.edits import apply, select
            from checker.rules import allowed, extra_rules, protected

            # Fall back to the original initialism, spacing and repetition rules.
            # No extra dictionary or second neural model is needed.
            spans = list(protected(text, {t.casefold() for t in self.terms}))
            edits = (e for e in extra_rules(text, {}) if allowed(e, spans))
            return apply(text, select(text, edits))
        return fixed


if __name__ == "__main__":
    checker = Desktop(sys.argv[1], sys.argv[2:])
    for line in sys.stdin:
        row = json.loads(line)
        action = checker.review if row.get("review") is True else checker
        print(
            json.dumps({"id": row["id"], "corrected": action(row["text"])}), flush=True
        )
    print("Skipped overlength passes", checker.skips, file=sys.stderr)
