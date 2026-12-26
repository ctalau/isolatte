"""Publish no text. Build a deterministic local technical proofreading diagnostic."""

import argparse
import html
import json
import re
import zipfile
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

VERSION = "3.15.3"
ROOT = f"python-{VERSION}-docs-html"
URL = f"https://www.python.org/ftp/python/doc/{VERSION}/{ROOT}.zip"
SHA = "c2cead823581fb090d02f10237d50c860dd272a3bddf87f379aff16177aa6d2d"
CACHE = Path(".cache")
CATEGORIES = ("agreement", "modal", "infinitive", "article", "spelling", "repetition")
N_PAIRS = 60
N_UNTOUCHED = 300
BLIND_SHA = "e4d70a013b3faeceeb14d762dad6abff6e66bf3eb7ddead5b76ff50768083511"


def digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def archive():
    CACHE.mkdir(exist_ok=True)
    file = CACHE / f"{ROOT}.zip"
    if not file.exists():
        with urlopen(URL, timeout=60) as response:
            data = response.read()
        if sha256(data).hexdigest() != SHA:
            raise ValueError("Unexpected Python documentation archive")
        file.write_bytes(data)
    if sha256(file.read_bytes()).hexdigest() != SHA:
        raise ValueError("Corrupt Python documentation archive")
    return zipfile.ZipFile(file)


@dataclass(frozen=True)
class Source:
    id: str
    text: str
    masked: str

    @property
    def page(self):
        return self.id.split("#")[0]


def extract(body):
    """Render conservative paragraph HTML. Mask inline code and parameters for mutation."""
    if re.search(
        r"<(?!/?(?:code|span|em|a|strong|abbr|i|b|kbd)\b)|versionmodified|footnote|math notranslate",
        body,
    ):
        return None
    chunks, safe = [], []
    protected = 0
    for part in re.split(r"(<[^>]+>)", body):
        if part.startswith("<"):
            if re.match(r"</?(?:code|em|kbd)\b", part):
                protected += -1 if part.startswith("</") else 1
        else:
            text = html.unescape(part)
            chunks.append(text)
            safe.append(re.sub(r"\S", "@", text) if protected else text)
    text, masked = (" ".join("".join(c).split()) for c in (chunks, safe))
    if not (
        9 <= len(text.split()) <= 32
        and re.match(
            r"^(?:A|An|The|This|These|Those|It|Its|If|When|You|For|By|In|To|Each|All|Any|They|"
            r"As|On|With|Python|Both|We|Most|Some|Only|One|Every|Unlike|While|Since|Using|"
            r"Other|New|Values|Objects) ",
            text,
        )
    ):
        return None
    if not text.endswith(".") or re.search(
        r"\.\s|[!?;:<>\[\]{}=|/\\™©]|\.\.|\d\.\d|\s[-*]\s|\b(\w+) \1\b", text
    ):
        return None
    if (
        text.count("(") != text.count(")")
        or text.count("“") != text.count("”")
        or protected
    ):
        return None
    # Reject common nominal fragments and dictionary definitions.
    finite = re.compile(
        r"\b(?:is|are|has|have|was|were|can|will|could|may|should|must|might|would|does|"
        r"do|returns|allows|uses|provides|contains|specifies|applies|represents|includes|"
        r"causes|takes|accepts|changes|requires|supports|becomes|means|creates|raises|"
        r"defaults|sets|refers|permits|indicates|consists|determines|defines|expects|"
        r"affects|forces)\b"
    )
    line = re.sub(r"\([^)]*\)", "", masked)
    if re.match(r"^(?:An?|The|This|These|Those|Each|Any|All) ", line):
        line = re.split(
            r"\b(?:who|that|which|where|when|if|until|while|with|for|to|such)\b|,", line
        )[0]
    elif re.match(r"^(?:If|When|Since|While) ", line):
        line = line.partition(",")[2]
    if re.match(r"^An? ", line) and not finite.search(" ".join(line.split()[:5])):
        return None
    if not finite.search(line) or re.search(
        r"\b(?:it|this) (?:are|have|do)\b|\b(?:they|these|you) (?:is|has|does)\b",
        masked,
        re.IGNORECASE,
    ):
        return None
    return text, masked


def sources():
    seen = set()
    with archive() as docs:
        for path in sorted(docs.namelist()):
            if not re.fullmatch(rf"{re.escape(ROOT)}/library/[^/]+\.html", path):
                continue
            body = (
                docs.read(path)
                .decode()
                .partition('<div class="body" role="main">')[2]
                .split('<div class="footer"', 1)[0]
            )
            for i, raw in enumerate(re.findall(r"<p>(.*?)</p>", body, re.DOTALL), 1):
                pair = extract(raw)
                if pair and pair[0].casefold() not in seen:
                    seen.add(pair[0].casefold())
                    yield Source(f"{path.split('/')[-1]}#{i}", *pair)


AGREE = {
    "is": "are",
    "are": "is",
    "has": "have",
    "have": "has",
    "does": "do",
    "do": "does",
    "provides": "provide",
    "returns": "return",
    "allows": "allow",
    "uses": "use",
    "takes": "take",
    "contains": "contain",
    "applies": "apply",
    "specifies": "specify",
    "accepts": "accept",
    "requires": "require",
    "supports": "support",
    "represents": "represent",
    "includes": "include",
    "changes": "change",
    "causes": "cause",
}
SPELL = {
    "function": "fucntion",
    "method": "methdo",
    "argument": "argumetn",
    "string": "stirng",
    "object": "obejct",
    "default": "defualt",
    "available": "availble",
    "returns": "retunrs",
    "value": "vlaue",
    "optional": "optinal",
    "file": "fiel",
    "class": "calss",
    "module": "moduel",
    "called": "caleld",
    "exception": "excpetion",
    "parameter": "paremeter",
    "different": "diferent",
    "specified": "specifed",
    "already": "alreday",
    "because": "becuase",
    "provided": "provied",
    "following": "folowing",
    "instead": "instaed",
    "without": "withuot",
    "otherwise": "otherwse",
    "number": "nubmer",
    "contains": "contians",
    "given": "gievn",
    "current": "currnet",
    "name": "naem",
    "implementation": "implmentation",
}
VERBS = (
    "be|have|use|make|get|create|specify|return|include|provide|take|contain|pass|"
    "supply|raise|change|call|read|handle|ensure|obtain|write|prevent|define|select|"
    "allow|accept|perform|represent|disable|enable|support|convert|determine|store|"
    "check|indicate|access|construct|manage|implement|retrieve|control|remove|"
    "collect|avoid|produce|compute|modify|open|close|parse|import|add|override|"
    "execute|load|omit|send|work|start|run|find|replace|process|compare|apply|"
    "configure|set|stop|continue|validate|keep|operate"
)


def mistakes(masked):
    """Yield the category, span in the original prose, and replacement text."""
    for m in re.finditer(
        r"\b(?:This|this|It|it|They|they|You|you|[Tt]he (?:function|method|argument|class|"
        r"file|module|object|parameter|value|default|result|name|type|list|key|attribute|"
        r"size|order|number|values|objects|arguments|parameters|methods|functions)|"
        r"[Tt]his (?:class|function|method|module|object|value|attribute|parameter|"
        r"argument|option)) ([a-z]+)\b",
        masked,
    ):
        verb = m[1]
        if verb in AGREE:
            yield "agreement", *m.span(1), AGREE[verb]
    for m in re.finditer(
        rf"\b(can|may|will|should|must|could|might|would|[Tt]o) ({VERBS})\b(?![-'])",
        masked,
    ):
        verb = m[2]
        # Restrict ambiguous nouns after prepositional “to”.
        if (
            m[1].lower() == "to"
            and verb
            in {
                "change",
                "access",
                "control",
                "work",
                "process",
                "use",
                "support",
                "set",
                "run",
                "return",
                "call",
                "handle",
            }
            and not re.match(
                r" (?:the|a|an|this|that|each|your|its|their|all|one|any|more|either|only|it|"
                r"another|zero|them|out|whether|if|how)\b",
                masked[m.end() :],
            )
        ):
            continue
        new = {
            "be": "is",
            "have": "has",
            "apply": "applies",
            "specify": "specifies",
            "supply": "supplies",
            "modify": "modifies",
            "access": "accesses",
            "process": "processes",
            "pass": "passes",
        }.get(verb, verb + "s")
        yield ("infinitive" if m[1].lower() == "to" else "modal"), *m.span(2), new
    for m in re.finditer(r"\b([Aa]n?) ([a-z]{3,})\b", masked):
        article, word = m.groups()
        if word.startswith(("one", "eu", "h", "u")):
            continue
        if article.lower() == ("an" if word[0] in "aeio" else "a"):
            yield (
                "article",
                *m.span(1),
                article[:1] if len(article) == 2 else article + "n",
            )
    for m in re.finditer(r"(?<![.\w-])[a-z]+\b(?![-'])", masked):
        word = m[0]
        if word in SPELL:
            yield "spelling", *m.span(), SPELL[word]
        if word in {
            "the",
            "of",
            "to",
            "is",
            "for",
            "in",
            "with",
            "from",
            "and",
            "can",
            "will",
            "are",
            "on",
            "by",
        }:
            yield "repetition", *m.span(), word + " " + word


def uid(text):
    return "ed-" + digest(text)[:20]


def sample(pool):
    """Hold out entire pages before looking for positions to corrupt."""
    pages, used = Counter(), set()
    clean = []
    options = {kind: [] for kind in CATEGORIES}
    for row in sorted(pool, key=lambda r: digest("source-" + r.id)):
        if int(digest(row.page), 16) % 3 == 0:
            if len(clean) < N_UNTOUCHED and pages[row.page] < 8:
                clean.append(row)
                pages[row.page] += 1
            continue
        for kind, a, b, repl in mistakes(row.masked):
            key = digest(f"{row.id}-{a}-{kind}")
            options[kind].append((key, row, a, b, repl))
    edits = []
    seen = {r.text.casefold() for r in pool}
    for kind in CATEGORIES:
        n = 0
        counts, docs = Counter(), Counter()
        for _, row, a, b, repl in sorted(options[kind]):
            text = row.text
            changed = text[:a] + repl + text[b:]
            token = text[a:b].lower()
            limit = {"agreement": 35, "article": 30, "modal": 32, "infinitive": 32}.get(
                kind, 12
            )
            if (
                row.id in used
                or docs[row.page] >= 4
                or pages[row.page] >= 10
                or counts[token] >= limit
                or changed.casefold() in seen
            ):
                continue
            edits.append(
                {
                    "id": row.id,
                    "text": text,
                    "corrupted": changed,
                    "category": kind,
                    "source_id": uid(text),
                    "error_id": uid(changed),
                }
            )
            seen.add(changed.casefold())
            used.add(row.id)
            counts[token] += 1
            pages[row.page] += 1
            docs[row.page] += 1
            n += 1
            if n == N_PAIRS:
                break
        if n != N_PAIRS:
            raise ValueError(f"{kind}: {n} eligible pairs")
    if len(clean) != N_UNTOUCHED:
        raise ValueError(f"Only {len(clean)} independent controls")
    return clean, edits


def blind_inputs(clean, edits):
    texts = [r.text for r in clean] + [
        x[key] for x in edits for key in ("text", "corrupted")
    ]
    by_id = {uid(t): t for t in texts}
    if len(by_id) != len(texts):
        raise ValueError("Duplicate benchmark input")
    return [{"id": k, "text": by_id[k]} for k in sorted(by_id)]


def export():
    pool = list(sources())
    clean, edits = sample(pool)
    blind = blind_inputs(clean, edits)
    index = [{"id": r.id, "source_id": uid(r.text)} for r in clean]
    print("Eligible", len(pool), "pages", len({r.page for r in pool}))
    for kind, rows in [("blind", blind), ("pairs", edits), ("untouched", index)]:
        path = CACHE / f"editor-{kind}.jsonl"
        payload = "".join(json.dumps(x) + "\n" for x in rows)
        if kind == "blind" and digest(payload) != BLIND_SHA:
            raise ValueError("Unexpected change to the frozen blind set")
        path.write_bytes(payload.encode())
        print(path, len(rows), digest(payload))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["export"])
    cli.parse_args()
    export()
