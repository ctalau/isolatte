"""Common text layer for CPU and GPU experiments. Keep original untouched spans intact."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass

TOKEN = re.compile(r"\w+(?:[-'’]\w+)*|[^\w\s]")
CLITIC = re.compile(r"(?:n['’]t|['’](?:s|ll|re|ve|m|d))$", re.IGNORECASE)


def split(text):
    spans = []
    for m in TOKEN.finditer(text):
        i, j = m.span()
        suffix = CLITIC.search(m.group())
        if suffix and suffix.start():
            spans.append((i, i + suffix.start()))
            i += suffix.start()
        spans.append((i, j))
    return [text[i:j] for i, j in spans], spans


def gap(a, b):
    if not a or not b or b in ".,!?;:%)}]" or a in "([{$" or CLITIC.fullmatch(b):
        return ""
    return " "


def reconstruct(text, words, spans, output):
    if words == output or not words or not output:
        return text
    positions = {}
    matcher = difflib.SequenceMatcher(None, words, output, autojunk=False)
    for i, j, count in matcher.get_matching_blocks():
        positions.update((j + n, i + n) for n in range(count))
    result = [text[: spans[0][0]]]
    for j, word in enumerate(output):
        if j:
            i = positions.get(j)
            if i and positions.get(j - 1) == i - 1:
                result.append(text[spans[i - 1][1] : spans[i][0]])
            else:
                result.append(gap(output[j - 1], word))
        result.append(word)
    result.append(text[spans[-1][1] :])
    return "".join(result)


@dataclass(frozen=True)
class Policy:
    passes: int
    threshold: float
    cautious: bool = False


def decide(words, choices, policy, dictionary):
    """choices are (word index including $START, winning action, posterior)."""
    from gec_tagger.editing import apply_tags_to_sequence

    tags = ["$KEEP"] * (len(words) + 1)
    for i, action, prob in choices:
        if prob < policy.threshold or action in {"$KEEP", "<OOV>", "<PAD>"}:
            continue
        if not i and not action.startswith("$APPEND_"):
            continue
        word = words[i - 1] if i else ""
        if not action.startswith("$APPEND_"):
            if word.casefold() in dictionary or any(c.isdigit() for c in word):
                continue
            if (
                action.startswith("$MERGE_")
                and i < len(words)
                and words[i].casefold() in dictionary
            ):
                continue
        if policy.cautious:
            # Typography and case changes need stronger support in a live editor.
            if prob < 0.94 and (
                action.startswith("$TRANSFORM_CASE")
                or action.endswith((".", ",", "!", "?", ":", ";"))
                or word in {",", ".", "!", "?", ":", ";"}
            ):
                continue
            if i and (
                word.isupper() and len(word) > 1 or any(c.isupper() for c in word[1:])
            ):
                continue
        tags[i] = action
    changed = apply_tags_to_sequence(["$START"] + words, tags)
    return changed[1:] if changed and changed[0] == "$START" else words


def correct(texts, predict, policy, terms=()):
    """Iterate only changed sentences. Abstain on cycles, preserve blank input."""
    dictionary = {t.casefold() for t in terms}
    sources = [split(t) for t in texts]
    tokens = [w for w, _ in sources]
    seen = [{tuple(w)} for w in tokens]
    active = [i for i, w in enumerate(tokens) if w]
    for _ in range(policy.passes):
        if not active:
            break
        candidates = predict([["$START"] + tokens[i] for i in active])
        pending = []
        for i, choices in zip(active, candidates, strict=True):
            new = decide(tokens[i], choices, policy, dictionary)
            if new and new != tokens[i]:
                if tuple(new) in seen[i]:
                    tokens[i] = sources[i][0]
                else:
                    tokens[i] = new
                    seen[i].add(tuple(new))
                    pending.append(i)
        active = pending
    return [
        reconstruct(t, *source, output)
        for t, source, output in zip(texts, sources, tokens, strict=True)
    ]
