"""One-pass GPU checker with a development-only model of edit reliability."""

import json
import sys
from pathlib import Path

import torch

from study.calibration import filter_edits, fit
from study.editor import Policy
from study.hosted import PINS, Hosted, evaluate

PROFILES = {"guard": (1, Policy(1, 0)), "web": (3, Policy(1, 0))}
TARGETS = {"guard": 0.02, "web": 0.04}


class Filtered(Hosted):
    gate = None

    def predict(self, batch):
        outputs = super().predict(batch)
        return [
            filter_edits(words[1:], edits, self.gate)
            for words, edits in zip(batch, outputs, strict=True)
        ]


def run(data, path, callback=None):
    service = Filtered()
    path.mkdir(exist_ok=True)
    for name, (count, policy) in PROFILES.items():
        while len(service.members) < count:
            service.add(list(PINS)[len(service.members)])
        with torch.inference_mode():
            service.gate = fit(super(Filtered, service).predict, TARGETS[name], 32)
        (path / (name + "-gate.json")).write_text(
            json.dumps(service.gate, indent=2) + "\n"
        )
        evaluate(service, name, data, path, PROFILES)
        if callback is not None:
            callback(service, name, policy)


if __name__ == "__main__":
    run(json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2]))
