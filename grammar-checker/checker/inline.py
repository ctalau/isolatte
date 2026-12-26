"""One editor policy over the Web ensemble, with local safeguards and precise edits."""

import difflib
import json
import re
from collections import Counter, OrderedDict
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

from baselines.office import Hunspell
from checker import FENCE, INLINE, _sentences
from checker.edits import apply, select
from checker.rules import extra_rules, protected

END = re.compile(r"""[.?!]["'’”\])]*$""")
WORD = re.compile(r"\w+(?:['’-]\w+)*|[^\s]")
LINE_END = re.compile(r"[^\S\n]*\n")
PLAIN = re.compile(r"(?<![\w'’.-])[a-z]{5,24}(?![\w'’-])")
CLIENT = build_opener(ProxyHandler({}))
ENDPOINT = "http://127.0.0.1:8902/probe"


def backend(texts):
    """Only connect to the explicitly started loopback service."""
    request = Request(
        ENDPOINT,
        data=json.dumps(texts, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json"},
    )
    with CLIENT.open(request, timeout=5) as reply:
        return json.loads(reply.read(262144))


def transpose(source, target):
    if (
        not target
        or len(source) != len(target)
        or not target.islower()
        or not target.isalpha()
    ):
        return False
    mismatch = [i for i, (a, b) in enumerate(zip(source, target)) if a != b]
    if len(mismatch) != 2:
        return False
    a, b = mismatch
    return b == a + 1 and source[a : b + 1] == target[a : b + 1][::-1]


def difference(text, output):
    """Recover disjoint word edits without marking the entire sentence."""
    left = list(WORD.finditer(text))
    right = list(WORD.finditer(output))
    ops = difflib.SequenceMatcher(
        None, [m[0] for m in left], [m[0] for m in right], autojunk=False
    )
    for op, i, j, p, q in ops.get_opcodes():
        if op == "equal":
            continue
        a = left[i - 1].end() if i else 0
        b = left[j].start() if j < len(left) else len(text)
        u = right[p - 1].end() if p else 0
        v = right[q].start() if q < len(right) else len(output)
        new = output[u:v]
        # Trim shared spaces at edit boundaries, but keep the replaced words whole.
        while a < b and new and text[a].isspace() and text[a] == new[0]:
            a += 1
            new = new[1:]
        while a < b and new and text[b - 1].isspace() and text[b - 1] == new[-1]:
            b -= 1
            new = new[:-1]
        if text[a:b] != new:
            yield {
                "start": a,
                "end": b,
                "replacement": new,
                "rule": "Web",
                "message": "Check this wording.",
            }


def safe(edit, blocks):
    a, b = edit["start"], edit["end"]
    return not any((a < j and b > i) or i < a == b < j for i, j in blocks)


class Inline:
    """Reusable per-document session. Editor decides whether to accept any edit."""

    def __init__(self, *, predict=backend, dictionary=None, words=()):
        self.predict = predict
        self.dictionary = Path(dictionary) if dictionary else None
        self.terms = {s.casefold() for s in words}
        if self.dictionary and self.dictionary.exists():
            self.terms.update(
                s.strip().casefold()
                for s in self.dictionary.read_text().splitlines()
                if s.strip()
            )
        self.rules = Hunspell()
        self.suggest = lru_cache(maxsize=4096)(self.rules._suggest)
        self.cache = OrderedDict()
        self.ignored = set()
        self._suggestions = lru_cache(maxsize=512)(self.suggestions)

    def learn(self, word):
        # Same UTF-8 vocabulary file and validation as the existing worker.
        from checker.rules import TOKEN

        word = word.strip().strip(".-'’")
        if (
            not TOKEN.fullmatch(word)
            or len(word) > 100
            or not any(c.isalnum() for c in word)
        ):
            raise ValueError("Select one word or acronym.")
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
        self.terms.add(word.casefold())
        self._suggestions.cache_clear()

    def suggestions(self, text, prediction):
        blocks = list(protected(text, self.terms))
        rules = [
            e
            for e in extra_rules(text, {})
            if e["rule"] in {"AcronymAgreement", "RepeatedFunctionWord"}
        ]
        for m in PLAIN.finditer(text):
            if any(m.start() < b and m.end() > a for a, b in blocks):
                continue
            replacement = self.suggest(m[0])
            if transpose(m[0], replacement):
                rules.append(
                    {
                        "start": m.start(),
                        "end": m.end(),
                        "replacement": replacement,
                        "rule": "Transposition",
                        "message": "Check for swapped letters.",
                    }
                )
        local = select(text, [e for e in rules if safe(e, blocks)])
        for candidate in difference(text, prediction):
            if safe(candidate, blocks) and not any(
                candidate["start"] <= e["end"] and e["start"] <= candidate["end"]
                for e in local
            ):
                rules.append(candidate)
        return select(text, [e for e in rules if safe(e, blocks)])

    def ignore(self, issue_id):
        """Dismiss one sentence occurrence and suggestion for this session."""
        if not isinstance(issue_id, str) or not re.fullmatch("[0-9a-f]{32}", issue_id):
            raise ValueError("Expected the id of an inline edit")
        self.ignored.add(issue_id)

    def check(self, text, *, typing=False, cursor=None):
        if not isinstance(text, str):
            raise TypeError("Expected a text string")
        if cursor is not None and (
            type(cursor) is not int or not 0 <= cursor <= len(text)
        ):
            raise ValueError("Cursor must be a code point offset within text")
        caret = cursor
        units = []
        cursor = 0
        literals = []
        for fence in [*FENCE.finditer(text), None]:
            stop = fence.start() if fence else len(text)
            section = text[cursor:stop]
            literals.extend(
                (cursor + m.start(), cursor + m.end()) for m in INLINE.finditer(section)
            )
            for pos, source in _sentences(section):
                start = cursor + pos
                if typing and caret is not None and start < caret < start + len(source):
                    continue
                if (
                    typing
                    and not END.search(source)
                    and not LINE_END.match(text, start + len(source))
                ):
                    continue
                units.append((start, source))
            if fence:
                cursor = fence.end()
        outputs = {}
        missing = []
        for source in dict.fromkeys(t for _, t in units):
            if source in self.cache:
                self.cache.move_to_end(source)
                outputs[source] = self.cache[source]
            else:
                missing.append(source)
        for i in range(0, len(missing), 12):
            batch = missing[i : i + 12]
            predictions = self.predict(batch)
            if (
                not isinstance(predictions, list)
                or len(predictions) != len(batch)
                or not all(isinstance(s, str) and s.strip() for s in predictions)
            ):
                raise ValueError("Incomplete checker response")
            for key, output in zip(batch, predictions, strict=True):
                outputs[key] = self.cache[key] = output
                if len(self.cache) > 512:
                    self.cache.popitem(last=False)
        occurrences = Counter()
        result = []
        for start, source in units:
            occurrences[source] += 1
            for e in self._suggestions(source, outputs[source]):
                a, b = e["start"] + start, e["end"] + start
                key = (
                    source,
                    occurrences[source],
                    e["start"],
                    e["end"],
                    e["rule"],
                    e["replacement"],
                )
                issue_id = sha256(json.dumps(key).encode()).hexdigest()[:32]
                item = dict(e, start=a, end=b, original=text[a:b], id=issue_id)
                if safe(item, literals) and issue_id not in self.ignored:
                    result.append(item)
        return result

    def correct(self, text):
        return apply(text, self.check(text))
