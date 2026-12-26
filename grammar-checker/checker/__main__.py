"""Check an English buffer, or run a persistent JSON Lines worker."""

import argparse
import json
import sys
from pathlib import Path

from . import Checker
from .edits import apply


def request(checker, data):
    if not isinstance(data, dict):
        raise TypeError("Expected a JSON object")
    if "learn" in data:
        if not isinstance(data["learn"], str):
            raise TypeError("Expected a word")
        checker.learn(data["learn"])
        return {"learned": data["learn"]}
    text = data["text"]
    edits = checker.check(text, typing=data.get("typing", False))
    return {"edits": edits, "corrected": apply(text, edits)}


def stream(checker, lines, out):
    for line in lines:
        try:
            result = request(checker, json.loads(line))
        except (ValueError, KeyError, TypeError, OSError) as exc:
            result = {"error": str(exc)}
        print(json.dumps(result, ensure_ascii=False), file=out, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("text", nargs="?", help="If omitted, read standard input.")
    source.add_argument(
        "--jsonl", action="store_true", help='Read one {"text":"..."} or {"learn":"..."} per line.'
    )
    parser.add_argument("--learn", metavar="WORD", action="append", default=[])
    parser.add_argument("--dictionary", type=Path, default=Path.home() / ".isolatte-words.txt")
    if not getattr(sys, "frozen", False):
        parser.add_argument(
            "--mode",
            choices=["desktop", "research", "review"],
            default="desktop",
            help="Research and review use separate non-commercial weights.",
        )
    args = parser.parse_args()
    checker = Checker(dictionary=args.dictionary, mode=getattr(args, "mode", "desktop"))
    for word in args.learn:
        checker.learn(word)
    if args.jsonl:
        stream(checker, sys.stdin, sys.stdout)
    elif args.text is not None or not args.learn:
        text = args.text if args.text is not None else sys.stdin.read()
        print(json.dumps(request(checker, {"text": text}), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
