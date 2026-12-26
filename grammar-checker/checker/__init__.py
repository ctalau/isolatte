"""Local English grammar checker. Use one persistent instance per worker."""

import re
from functools import lru_cache
from pathlib import Path

from baselines.harper import Harper

from .edits import apply, select
from .rules import TOKEN, allowed, extra_rules, keep_rule, protected
from .tagger import Tagger

BOUNDARY = re.compile(r'\n+|(?<=[.!?])(?=\s+)|(?<=[.!?]["”])(?=\s+)')
ABBREVIATION = re.compile(r"\b(?:e\.g|i\.e|Dr|Mr|Mrs|Ms|Prof|St|vs|[A-Z])\.$")
INLINE = re.compile(r"`[^`\n]*`?")
FENCE = re.compile(r"```.*?(?:```|\Z)", re.DOTALL)


def _sentences(text):
    """Keep offsets through line breaks, skipped code and long buffers."""
    cursor = 0
    for boundary in BOUNDARY.finditer(text):
        end = boundary.start()
        if not boundary.group() and ABBREVIATION.search(text, max(cursor, end - 10), end):
            continue
        yield from _chunks(text, cursor, end)
        cursor = boundary.end()
    yield from _chunks(text, cursor, len(text))


def _chunks(text, start, end):
    while start < end:
        if text[start].isspace():
            start += 1
            continue
        # Keep each inference bounded. Prefer a word boundary.
        stop = min(start + 600, end)
        if stop < end:
            space = text.rfind(" ", start, stop)
            if space > start:
                stop = space
        yield start, text[start:stop].rstrip()
        start = stop


class Checker:
    def __init__(self, *, dictionary=None, words=(), mode="desktop", folder=None, threads=2):
        self.dictionary = Path(dictionary) if dictionary is not None else None
        terms = {word.strip().strip(".-'’") for word in words}
        if self.dictionary and self.dictionary.exists():
            terms.update(
                line.strip().strip(".-'’")
                for line in self.dictionary.read_text(encoding="utf-8").splitlines()
            )
        terms.discard("")
        self.terms = {word.casefold() for word in terms}
        self.rules = Harper(terms)
        # This upstream rule prints words to native stdout in harper-py 0.2.
        # It is outside our allowlist and breaks JSONL stream framing.
        self.rules.linter.set_lint_config({"LookingForwardTo": False})
        self.mode = mode
        if mode not in {"desktop", "research", "review"}:
            raise ValueError(f"Unknown checker mode {mode!r}")
        self.model = self.reviewer = None
        if mode != "research":
            self.model = Tagger(folder=folder, threads=threads)
        if mode != "desktop":
            from baselines.roberta import Roberta

            self.reviewer = Roberta()
        # Cache only this worker's recent sentences. Bound retention on long documents.
        self._cached = lru_cache(maxsize=256)(self._sentence)
        self._previous = {}

    def learn(self, word):
        word = word.strip().strip(".-'’")
        if not TOKEN.fullmatch(word) or len(word) > 100 or not any(c.isalnum() for c in word):
            raise ValueError("Select a single word or acronym, up to 100 characters.")
        if word.casefold() in self.terms:
            return
        if self.dictionary:
            self.dictionary.parent.mkdir(parents=True, exist_ok=True)
            with self.dictionary.open("a+b") as f:
                if f.tell():
                    f.seek(-1, 2)
                    if f.read() != b"\n":
                        f.write(b"\n")
                f.write((word + "\n").encode())
        self.rules.add_words([word])
        self.terms.add(word.casefold())
        self._cached.cache_clear()
        self._previous.clear()

    def _sentence(self, text):
        spans = list(protected(text, self.terms))
        if not text or any(a == 0 and b == len(text) for a, b in spans):
            return []
        candidates = []
        if self.model:
            candidates.extend(extra_rules(text, self.model.verbs))
            for e in self.model.check(text):
                # Some repetitions are intensifiers, complements or phrasal verbs.
                if e["rule"] == "$DELETE" and text[e["start"] : e["end"]].strip().lower() in {
                    "very",
                    "really",
                    "so",
                    "can",
                    "in",
                    "on",
                    "is",
                }:
                    continue
                candidates.append(e)
        if self.reviewer:
            first = select(text, (e for e in candidates if allowed(e, spans)))
            for e in self.reviewer.check(text):
                if e["confidence"] < 0.75:
                    continue
                # One construction may have incompatible repairs on adjacent
                # words ("This are" -> "These are" or "This is"). Prefer the
                # first pass in that region, preserve unrelated suggestions.
                if any(
                    e["start"] <= prev["end"] + 1 and prev["start"] <= e["end"] + 1
                    for prev in first
                ):
                    continue
                candidates.append(e)
        candidates.extend(e for e in self.rules.check(text) if keep_rule(text, e))
        return select(text, (e for e in candidates if allowed(e, spans)))

    def check(self, text, *, typing=False):
        """Check a buffer. When typing, withhold suggestions touching its unfinished last word."""
        if not isinstance(text, str):
            raise TypeError("Expected a text string")
        edits = []
        current = {}
        cursor = 0
        for match in FENCE.finditer(text):
            edits.extend(self._range(text, cursor, match.start(), current))
            cursor = match.end()
        edits.extend(self._range(text, cursor, len(text), current))
        self._previous = current
        if typing and text and text[-1].isalnum():
            last = len(text)
            while last and (text[last - 1].isalnum() or text[last - 1] in "_’'"):
                last -= 1
            edits = [e for e in edits if e["end"] <= last and e["start"] < last]
        return edits

    def _range(self, text, cursor, end, current):
        # A sentence boundary or long chunk can fall inside inline code.
        # Also check original inline spans before emitting any cached edit.
        literals = INLINE.finditer(text, cursor, end)
        literal = next(literals, None)
        for start, sentence in _sentences(text[cursor:end]):
            offset = cursor + start
            # Reuse the last document even when it exceeds the small LRU.
            local = self._previous.get(sentence)
            if local is None:
                local = self._cached(sentence)
            current[sentence] = local
            for edit in local:
                a, b = edit["start"] + offset, edit["end"] + offset
                while literal and literal.end() <= a:
                    literal = next(literals, None)
                if literal and literal.start() < b:
                    continue
                yield dict(edit, start=a, end=b, original=text[a:b])

    def correct(self, text):
        return apply(text, self.check(text))
