"""Small, conservative grammar and spelling checks for technical prose."""

import re

# Keep style preferences (Oxford commas, dashes, ellipses, etc.) out of grammar.
RULES = frozenset(
    [
        "AnA",
        "PronounVerbAgreement",
        "ThereIsAgreement",
        "ModalOf",
        "ModalBeAdjective",
        "AdjectiveDoubleDegree",
        "RegularIrregulars",
        "InflectedVerbAfterTo",
        "WrongApostrophe",
        "CapitalizePersonalPronouns",
        "ItsContraction",
        "OpenCompounds",
        "The",
        "OneOfTheSingular",
        "TheyToThem",
        "ThereToTheir",
        "MissingTo",
        "DiscourseMarkers",
    ]
)
PROTECTED = re.compile(
    r"`[^`\n]*`?|https?://\S+|www\.\S+|[\w.+-]+@[\w.-]+|</?[A-Za-z][^>\n]*>"
    r"|\b(?:[A-Z]{2,}s?|\w*[a-z][A-Z]\w*|\w*[_\d]\w*|\w{35,})\b"
)
TOKEN = re.compile(r"[\w.+#’'-]+")
GERUND = re.compile(
    r"\b(?:look(?:s|ed|ing)? forward to|object(?:s|ed|ing)? to|"
    r"enjoy(?:s|ed|ing)?|avoid(?:s|ed|ing)?|consider(?:s|ed|ing)?|"
    r"finish(?:es|ed|ing)?|suggest(?:s|ed|ing)?) "
    r"(?P<verb>[a-z]+)\b(?= (?:the|a|an|my|our|your|their|his|her|it|them|us|you|me|from|with)\b)",
    re.IGNORECASE,
)
# After a complement-taking verb an ambiguous base form can also be a noun.
# Use the narrow construction above, require a known verb, and skip modals.
NON_VERBS = frozenset(
    [
        "that",
        "if",
        "whether",
        "what",
        "how",
        "where",
        "why",
        "when",
        "who",
        "can",
        "should",
        "must",
        "may",
        "would",
        "could",
        "might",
        "will",
    ]
)
PUNCT = re.compile(r"(?<=[a-z][,;])(?=[a-z])")
REPETITION = re.compile(r"\b(the|a|an|of|to|and|for|from|with) +\1\b", re.IGNORECASE)


def protected(text, vocabulary):
    for match in PROTECTED.finditer(text):
        yield match.span()
    for match in TOKEN.finditer(text):
        word = match.group().strip(".-'’")
        if (
            word.casefold() in vocabulary
            or word.casefold().removesuffix("'s").removesuffix("’s") in vocabulary
        ):
            left = match.start() + match.group().find(word)
            yield left, left + len(word)


def allowed(edit, spans):
    a, b = edit["start"], edit["end"]
    return not any(a < end and b > start for start, end in spans)


# For familiar initialisms with an unambiguous count, agreement is much
# easier to infer from the expansion. Don't guess for e.g. US, UN or CSS.
ACRONYM = re.compile(
    r"\b(?P<term>LLM|API|GPU|CPU|URL|SDK|IDE|PDF|GUI|CLI|UI)(?P<plural>s?) "
    r"(?P<verb>is|are|has|have|was|were|do|does)\b"
)
SINGULAR = {"are": "is", "have": "has", "were": "was", "do": "does"}
PLURAL = {single: plural for plural, single in SINGULAR.items()}


def extra_rules(text, verbs):
    for m in ACRONYM.finditer(text):
        # Exclude coordinated subjects, questions and the subjunctive.
        prefix = text[: m.start()].lower()
        if prefix and not re.fullmatch(
            r"(?:the|an?|this|that|these|those|our|my|your|its|their) ", prefix
        ):
            continue
        new = (PLURAL if m["plural"] else SINGULAR).get(m["verb"])
        if new:
            yield {
                "start": m.start("verb"),
                "end": m.end("verb"),
                "replacement": new,
                "rule": "AcronymAgreement",
                "message": f"Match the verb to {m['term']}{m['plural']}.",
            }
    for m in PUNCT.finditer(text):
        yield {
            "start": m.start(),
            "end": m.end(),
            "replacement": " ",
            "rule": "MissingSpace",
            "message": "Add a space after the punctuation.",
        }
    for m in REPETITION.finditer(text):
        yield {
            "start": m.start(),
            "end": m.end(),
            "replacement": m[1],
            "rule": "RepeatedFunctionWord",
            "message": "Check the repeated word.",
        }
    for m in GERUND.finditer(text):
        word = m["verb"]
        new = verbs.get(word + "_VB_VBG")
        if new and word not in NON_VERBS:
            yield {
                "start": m.start("verb"),
                "end": m.end("verb"),
                "replacement": new,
                "rule": "Gerund",
                "message": "Use the -ing form after this expression.",
            }


def _nearby(a, b):
    """One insertion, deletion, substitution or adjacent transposition."""
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) < len(b):
        a, b = b, a
    i = next((i for i in range(len(b)) if a[i] != b[i]), len(b))
    if len(a) != len(b):
        return a[i + 1 :] == b[i:]
    return a[i + 1 :] == b[i + 1 :] or (
        a[i : i + 2][::-1] == b[i : i + 2] and a[i + 2 :] == b[i + 2 :]
    )


def keep_rule(text, edit):
    rule = edit["rule"]
    if rule != "SpellCheck":
        return rule in RULES
    before, after = text[edit["start"] : edit["end"]], edit["replacement"]
    # Don't force US spelling or let fuzzy spelling rewrite proper nouns.
    if not (
        len(before) >= 4
        and before.isalpha()
        and after.isalpha()
        and before.islower()
        and after.islower()
    ):
        return False
    if before.replace("ise", "ize").replace("our", "or") == after:
        return False
    return _nearby(before, after)
