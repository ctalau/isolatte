"""Rebuild local English test splits. See README.md for licenses and sampling."""

import io
import json
import tarfile
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
CACHE = HERE / "cache"
RAW = "https://raw.githubusercontent.com"
JFLEG = f"{RAW}/keisks/jfleg/ee06ff806a208aba815ac45313f4e750a48330a5/test"
CWEB = f"{RAW}/SimonHFL/CWEB/08d1da0ff2b78885b1f060b4fa11460a98eb9218/data/raw"
CONLL = "https://www.comp.nus.edu.sg/~nlp/conll14st/conll14st-test-data.tar.gz"


def fetch(url, expected=None):
    path = CACHE / url.rsplit("/", 1)[-1]
    if not path.exists():
        with urlopen(url, timeout=60) as response:
            data = response.read()
        path.write_bytes(data)
    data = path.read_bytes()
    if expected is not None and sha256(data).hexdigest() != expected:
        raise ValueError(f"Checksum mismatch: {path}")
    return data


def untokenize(text):
    """Undo common token boundaries in JFLEG and NUCLE, preserving word forms."""
    output = ""
    glued = False
    quoted = False
    for token in text.split():
        if token in {"``", "''"}:
            token = '"'
        suffix = token in {
            ".",
            ",",
            "?",
            "!",
            ":",
            ";",
            "%",
            ")",
            "]",
            "...",
            "'",
            "'s",
            "n't",
            "'m",
            "'re",
            "'ve",
            "'d",
            "'ll",
        } or (token == '"' and quoted)
        if output and not (glued or suffix):
            output += " "
        output += token
        glued = token in {"(", "[", "$"} or (token == '"' and not quoted)
        if token == '"':
            quoted = not quoted
    return output


def row(category, i, source, *refs):
    return {"id": f"{category}-{i:04d}", "text": source, "refs": refs, "category": category}


def jfleg():
    files = ("src", "ref0", "ref1", "ref2", "ref3")
    columns = [fetch(f"{JFLEG}/test.{ext}").decode().splitlines() for ext in files]
    for i, lines in enumerate(zip(*columns, strict=True), 1):
        yield row("jfleg", i, *map(untokenize, lines))


def cweb():
    for split in ("G", "S"):
        prefix = f"{CWEB}/CWEB-{split}.test"
        columns = [
            fetch(f"{prefix}.{ext}").decode().splitlines() for ext in ("source", "ann1", "ann2")
        ]
        samples = [
            row(f"cweb-{split.lower()}", i, *lines)
            for i, lines in enumerate(zip(*columns, strict=True), 1)
        ]
        samples.sort(key=lambda r: sha256(r["id"].encode()).digest())
        yield from samples[:1000]


def m2_pairs(data):
    for block in data.strip().split("\n\n"):
        sentence, *edits = block.splitlines()
        words = sentence.removeprefix("S ").split()
        corrected = []
        cursor = 0
        for edit in edits:
            span, _, replacement, *_ = edit.split("|||")
            start, end = map(int, span.split()[1:])
            if not cursor <= start <= end <= len(words):
                raise ValueError(f"Invalid edit span {span}")
            corrected.extend(words[cursor:start])
            corrected.extend(replacement.split())
            cursor = end
        corrected.extend(words[cursor:])
        yield untokenize(" ".join(words)), untokenize(" ".join(corrected))


def conll_data():
    return fetch(CONLL, "d45784ef928b47521d2fb30f4fa24e59d316357f1567eae922ce02560ba6cf04")


def conll14():
    # The combined M2 file collapses identical annotations. Read both originals.
    with tarfile.open(fileobj=io.BytesIO(conll_data()), mode="r:gz") as archive:
        columns = [
            m2_pairs(
                archive.extractfile(f"conll14st-test-data/noalt/official-2014.{n}.m2")
                .read()
                .decode()
            )
            for n in (0, 1)
        ]
    for i, ((a, ref1), (b, ref2)) in enumerate(zip(*columns, strict=True), 1):
        if a != b:
            raise ValueError(f"CoNLL sources disagree at line {i}")
        yield row("conll14", i, a, ref1, ref2)


def main():
    CACHE.mkdir(exist_ok=True)
    for dataset, count, expected in [
        (jfleg, 747, "f8d14e554ec42e638df64b52126b41cd9bcbe3011a9f57d9f0a960987a2299c2"),
        (cweb, 2000, "e26ef165fcf979019a2b83163a766936658cb60a2172888476072fa7456a5dab"),
        (conll14, 1312, "a78d6151586d58a1443694137ce3bc08483849afa68cf959cbf23447274eb480"),
    ]:
        rows = list(dataset())
        if len(rows) != count:
            raise ValueError(f"Expected {count} rows from {dataset.__name__}, got {len(rows)}")
        path = CACHE / f"{dataset.__name__}.jsonl"
        payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode()
        if sha256(payload).hexdigest() != expected:
            raise ValueError(f"Unexpected {dataset.__name__} data or preprocessing")
        clean = sum(all(ref == r["text"] for ref in r["refs"]) for r in rows)
        print(path.name, len(rows), "unanimous clean", clean, sha256(payload).hexdigest())
        path.write_bytes(payload)


if __name__ == "__main__":
    main()
