"""Half-open spans in Unicode code points, relative to the original string."""


def select(text, candidates):
    """First matching rule wins. Two insertions at the same boundary conflict."""
    chosen = []
    for edit in candidates:
        a, b = edit["start"], edit["end"]
        if not 0 <= a <= b <= len(text):
            raise ValueError(f"Bad span {a}..{b} for {len(text)} characters")
        if text[a:b] == edit["replacement"]:
            continue
        if any((a < e["end"] and b > e["start"]) or a == e["start"] for e in chosen):
            continue
        chosen.append(edit)
    return sorted(chosen, key=lambda e: e["start"])


def apply(text, edits):
    for e in reversed(edits):
        text = text[: e["start"]] + e["replacement"] + text[e["end"] :]
    return text
