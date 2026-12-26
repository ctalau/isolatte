"""Export the 500 examples and product labels from Sahu et al. (2020), ref. 26.

Paper: https://doi.org/10.30534/ijatcse/2020/201922020
The pinned workbook matches the file linked from https://sites.google.com/view/idoresearch/home.
Keep the downloaded workbook, sentences, labels and predictions out of Git.
"""

import argparse
import io
import json
import re
import zipfile
from collections import Counter
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen
from xml.etree import ElementTree

REVISION = "17b2038453c06e66609d9cec3e4e4624e8bfbb66"
URL = f"https://raw.githubusercontent.com/sub1120/grammar-error-correction/{REVISION}/Dataset/GTD.xlsx"
SHA256 = "aad8421c6698a6d5348e184523990bef2675973a177714a9464cfb57e386c758"
CACHE = Path(".cache")
WORKBOOK = CACHE / "sahu-GTD.xlsx"
PRODUCTS = (
    "Grammarly",
    "Ginger",
    "ProWritingAid",
    "LanguageTool",
    "After the Deadline",
)
NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def download(path=WORKBOOK):
    if path.exists():
        data = path.read_bytes()
    else:
        with urlopen(URL, timeout=60) as response:
            data = response.read()
    if sha256(data).hexdigest() != SHA256:
        raise ValueError(f"GTD.xlsx checksum mismatch at {path}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return data


def normalize(text):
    return " ".join(text.split())


def alternatives(cell):
    # Slash in and/or, $650/month and b/w (rows 138, 139, 141) is literal.
    # Row 436 has an empty final field.
    parts = re.split(r"(?<!and)/(?!month\b|w\b)", cell)
    return [normalize(p) for p in parts if p.strip()]


def examples(data):
    """Read only values from Sheet1. Ignore the header, summary formulas and formatting."""
    with zipfile.ZipFile(io.BytesIO(data)) as book:
        strings = ElementTree.fromstring(book.read("xl/sharedStrings.xml"))
        shared = ["".join(t.text or "" for t in s.iter(NS + "t")) for s in strings]
        sheet = ElementTree.fromstring(book.read("xl/worksheets/sheet1.xml"))
    rows = []
    for row in sheet.iter(NS + "row"):
        if not 2 <= int(row.attrib["r"]) <= 501:
            continue
        values = {}
        for cell in row.findall(NS + "c"):
            raw = cell.findtext(NS + "v")
            if raw is not None:
                values[cell.attrib["r"][0]] = (
                    shared[int(raw)] if cell.get("t") == "s" else raw
                )
        n = int(values["A"])
        if n != len(rows) + 1 or any(values[k] not in {"YES", "NO"} for k in "GHIJK"):
            raise ValueError(f"Invalid record {n}")
        rows.append(
            {
                "id": f"sahu-{n:03d}",
                "text": normalize(values["C"]),
                "refs": alternatives(values["B"]),
                "category": values["D"],
                "products": {
                    name: values[k] == "YES"
                    for name, k in zip(PRODUCTS, "GHIJK", strict=True)
                },
            }
        )
    if sorted(Counter(r["category"] for r in rows).values()) != [100] * 5:
        raise ValueError("Expected 100 sentences in each of five categories")
    return rows


def export():
    rows = examples(download())
    blind = [{"id": r["id"], "text": r["text"]} for r in rows]
    for name, records in [("blind", blind), ("key", rows)]:
        path = CACHE / f"sahu-{name}.jsonl"
        payload = "".join(json.dumps(r) + "\n" for r in records).encode()
        path.write_bytes(payload)
        print(path, len(records), sha256(payload).hexdigest())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["export"])
    cli.parse_args()
    export()
