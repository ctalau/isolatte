"""Measure elapsed time from typing a period to a Tk result on a warm private service."""

import json
import resource
import time
import tkinter as tk
from pathlib import Path

from bench.run import load_predictions
from checker.desktop import Editor
from checker.edits import apply
from checker.inline import Inline, backend
from study.editor_eval import read
from study.typing_replay import latency


def measure(predict=backend):
    state = {}
    times = []

    def timed(batch):
        started = time.perf_counter()
        predictions = predict(batch)
        state["wire_ms"] = 1000 * (time.perf_counter() - started)
        return predictions

    class Probe(Editor):
        def display(self, issues):
            super().display(issues)
            self.root.update_idletasks()
            state["end"] = time.perf_counter()

    root = tk.Tk()
    app = Probe(root, lambda: Inline(predict=timed), inline=True)

    def wait(test):
        deadline = time.monotonic() + 15
        while not test():
            root.update()
            if app.status["text"] in ("Check failed", "Unable to finish"):
                raise RuntimeError("Editor service failed")
            if time.monotonic() > deadline:
                raise TimeoutError("No visible result")
            time.sleep(0.002)

    try:
        wait(lambda: app.checker is not None)
        expected = load_predictions(Path(".cache/editor-inline.jsonl"))
        rows = read(".cache/editor-blind.jsonl")
        # Warm up on the last two rows. Test every tenth source in blind ID order.
        for i, row in enumerate(rows[-2:] + rows[::10]):
            text = row["text"]
            assert text.endswith(".")
            app.text.replace("1.0", "end-1c", text[:-1])
            root.update()
            state.clear()
            start = time.perf_counter()
            app.text.insert("end", ".")
            wait(lambda: "end" in state)
            assert app.checked == text
            if i >= 2:
                times.append(
                    {
                        "visible_ms": 1000 * (state["end"] - start),
                        "wire_ms": state["wire_ms"],
                        "issue": bool(app.issues),
                        "differs": apply(text, app.issues) != expected[row["id"]],
                    }
                )
            if i % 20 == 0:
                print("Completed", i, flush=True)
    finally:
        app.close()
    positive = [t["visible_ms"] for t in times if t["issue"]]
    result = {
        "n": len(times),
        "debounce_ms": app.debounce_ms,
        "poll_ms": 25,
        "visible": latency([r["visible_ms"] for r in times]),
        "with_suggestions": len(positive),
        "suggestions_only": latency(positive) if positive else None,
        "round_trip": latency([r["wire_ms"] for r in times]),
        "changed_outputs": sum(t["differs"] for t in times),
        "peak_process_mib": round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2
        ),
    }
    Path(".cache/visible-times.json").write_text(json.dumps(times))
    return result


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
