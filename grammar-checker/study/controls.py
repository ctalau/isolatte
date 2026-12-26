"""Re-run existing local controls only on the fresh CTSEG challenge."""

import json
import sys
from pathlib import Path

from bench.run import engine
from study.inputs import read

if __name__ == "__main__":
    name = sys.argv[1]
    predict = engine(name)
    with Path(f".cache/ctseg-{name}.jsonl").open("w") as stream:
        for x in read(".cache/ctseg-input.jsonl"):
            print(
                json.dumps({"id": x["id"], "corrected": predict(x["text"])}),
                file=stream,
            )
