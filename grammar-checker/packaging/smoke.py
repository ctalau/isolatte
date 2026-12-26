"""Run extracted CLI from an empty directory with no ambient Python environment."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def smoke(executable):
    app = executable.parent
    weights = list(app.rglob("*.onnx"))
    assert weights == [app / "_internal/.cache/pb/model.int8.onnx"], weights
    with tempfile.TemporaryDirectory(dir=app.parent) as temp:

        def run(*args, lines=""):
            return subprocess.run(
                [executable, *args],
                input=lines,
                cwd=temp,
                check=True,
                timeout=60,
                env={"HOME": temp, "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"},
                stdout=subprocess.PIPE,
                text=True,
            ).stdout

        assert "--mode" not in run("--help")
        sample = "She have two cat."
        result = json.loads(run(sample))
        assert result["corrected"] == "She has two cats.", result
        data = '{"learn":"Isolatte"}\n{"text":"She have two cat."}\n'
        response = run("--dictionary", "words.txt", "--jsonl", lines=data)
        learned, checked = map(json.loads, response.splitlines())
        regression = "I'm looking forward to visit the new office."
        json.loads(run("--jsonl", lines=json.dumps({"text": regression}) + "\n"))
        assert learned == {"learned": "Isolatte"}, learned
        assert (Path(temp) / "words.txt").read_text().strip() == "Isolatte"
        assert checked["corrected"] == result["corrected"], checked
        print("Extracted CLI, dictionary and streaming checks passed.")


if __name__ == "__main__":
    smoke(Path(sys.argv[1]).resolve())
