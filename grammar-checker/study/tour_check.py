"""One paragraph per invocation. Sends input to external models via OpenRouter."""

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from checker.inline import difference
from study.sahu_score import RESULTS
from study.tour_gate import MEMBERS, review_output
from study.tour_score import vote
from study.tournament import PANELS, check, long_form, task


def suggest(text, mode, request=check):
    if not text.strip():
        raise ValueError("Expected nonempty English prose")
    gate = json.loads((RESULTS / "tour-gate.json").read_text())
    draft = {}
    billing = {}

    def one(name):
        model, prompt, user = task(name, text, [draft[n] for n in PANELS.get(name, [])])
        reply = request(user, prompt, model)
        if not reply["corrected"].strip():
            raise ValueError("Empty revision")
        return name, reply

    def stage(names):
        with ThreadPoolExecutor(5) as pool:
            for n, r in pool.map(one, names):
                draft[n] = r["corrected"]
                billing[n] = r["usd"]

    if mode == "revise" and long_form(text):
        stage(PANELS["revise"])
        stage(["revise"])
        out = draft["revise"]
    elif mode in ("f1", "f05", "revise", "recall"):
        if gate["members"] != MEMBERS:
            raise ValueError("Unexpected model order")
        stage(MEMBERS[:5])
        stage(MEMBERS[5:])
        out = review_output(
            text, [draft[n] for n in MEMBERS], gate, "f1" if mode == "revise" else mode
        )
    elif mode.startswith("vote"):
        stage(MEMBERS[:5])
        out = vote(text, [draft[n] for n in MEMBERS[:5]], int(mode[-1]))
    else:
        if mode in PANELS:
            stage(PANELS[mode])
        stage([mode])
        out = draft[mode]
    edits = [dict(e, rule="Proofread-" + mode) for e in difference(text, out)]
    return {
        "corrected": out,
        "edits": edits,
        "usd": sum(billing.values()),
        "calls": len(billing),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=[
            "recall",
            "f1",
            "f05",
            "revise",
            "strict",
            "ds",
            "broad",
            "gemma",
            "muse",
            "critic",
            "judge",
            "final",
            "referee",
            "vote2",
            "vote3",
            "vote4",
            "vote5",
        ],
    )
    print(json.dumps(suggest(sys.stdin.read().strip(), parser.parse_args().mode)))
