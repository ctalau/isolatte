"""Reproduce the 28 English inputs from Deckert's three annotated figures.

Source: Katharina Deckert (2026), A Corpus Linguistic Perspective on Error
Detection and Correction in English Academic Texts. There’s an AI for That?
https://doi.org/10.62408/ai-ling.v5i1.68, figures 2–4, PDF pages 38–40.
Adaptations: OCR and transcription repair, removal of correction markup,
paragraph splitting and selection of the printed US and UK alternatives.
The derived research inputs remain CC BY-NC-SA 4.0, with credit to Deckert.
https://creativecommons.org/licenses/by-nc-sa/4.0/

From grammar-checker/, download PDF_URL to .cache/deck.pdf and run
python -m study.deckert_input. No network calls. Existing files are verified
and never overwritten. Use --verify-only to check a local reconstruction
without OCR. Python 3.12 and Debian 13 packages used for the OCR run:
poppler-utils 25.03.0-5+deb13u4, tesseract-ocr 5.5.0-1+b1,
tesseract-ocr-eng 1:4.1.0-2 (eng.traineddata SHA-256
7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

PDF_URL = "https://ai-ling.publia.org/ai_ling/article/download/68/60/963"
PDF_SHA256 = "50f9bea5411fa037295e214442e32118c7c5ab1f531b7dad4479111c53776d08"
INPUT_SHA256 = "d2486d24bd2f11bafd5417ff341901e44a448e28c1fe68b01ddfce4530ea1183"

# Digests after joining line wraps and removing printed answers. Offsets below
# index Unicode characters in these streams, before selecting either locale.
OCR_SHA256 = (
    "1d72e5a08362ebe9bf6d98780c60c6f07ea44ea685ba52d395081bff52fba1c1",
    "0a0d9ce0a90beefc4980b86d7d48ad77fa049c43b4d2cfe0e198ecadc1b73a7c",
    "d835d4027fd302205d779c5d9180caf887d460170999d47208aabdb582de6aa1",
)
PARAGRAPH_LENGTHS = (
    (1364, 825, 808),
    (432, 520, 645, 640, 667, 498),
    (590, 577, 711, 543, 578),
)

# (offset, OCR, transcription). Preserve the deliberately introduced errors.
PATCHES = (
    (
        (106, "t", " l"),
        (109, "-", " "),
        (272, "e", "o"),
        (1026, "-c", " e"),
        (1078, "-", " "),
        (1143, " ", ""),
        (1211, "l", "I"),
        (1286, "", " "),
        (1290, "e", "o"),
        (1764, "", "’"),
        (1879, "F", "T"),
        (2010, "-", " "),
        (2303, "-", " "),
        (2547, "- ", ""),
        (2588, "l", "I"),
        (2741, "-", " "),
    ),
    (
        (63, "e", "o"),
        (355, "eJ", "a l"),
        (398, "ee", "oc"),
        (717, "e", "c"),
        (721, "-", " "),
        (911, ".", ""),
        (1106, "e", "o"),
        (1108, "", " "),
        (1219, "E", "T"),
        (1478, "e", "o"),
        (1958, "", "’"),
        (2252, "-", " "),
        (2788, "E", "T"),
        (2868, "-", " "),
        (3088, " —", ""),
    ),
    (
        (171, "e", "o"),
        (242, "t", " l"),
        (245, "-e", " o"),
        (276, "e", "c"),
        (373, "F", "T"),
        (482, "-", " "),
        (519, "", "r"),
        (1563, "F", "T"),
        (1802, "e", "o"),
        (1919, "e", "c"),
        (1923, "—", " "),
        (2125, "-", " "),
        (2505, "e", "c"),
        (2535, "-c", " e"),
        (2592, " -", ""),
        (2669, "-", " "),
        (2674, "e", "c"),
        (2722, "-", " "),
    ),
)


def verify(data, expected, what):
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ValueError(f"{what} SHA-256 {actual} differs from {expected}")


def paragraphs(image, index):
    raw = subprocess.check_output(
        ["tesseract", str(image), "stdout", "--psm", "6", "-l", "eng"],
        env={**os.environ, "OMP_THREAD_LIMIT": "1"},
    ).decode("utf-8")
    # Each inline suggested correction starts with > and ends in a printed
    # code. The OCR sometimes mistakes a 5 for S but preserves the brackets.
    text, removed = re.subn(r"\s*>[^>]*?\[[A-Z0-9]+\]", "", " ".join(raw.split()))
    if removed != 50:
        raise ValueError(f"Expected 50 answers on PDF page {38 + index}, got {removed}")
    verify(text.encode(), OCR_SHA256[index], f"OCR on PDF page {38 + index}")
    for start, old, new in reversed(PATCHES[index]):
        end = start + len(old)
        if text[start:end] != old:
            raise ValueError(f"Unexpected OCR at page {38 + index}, offset {start}")
        text = text[:start] + new + text[end:]
    parts = []
    pos = 0
    for length in PARAGRAPH_LENGTHS[index]:
        parts.append(text[pos : pos + length])
        pos += length + 1
    if " ".join(parts) != text or pos != len(text) + 1:
        raise ValueError(f"Paragraph boundaries changed on page {38 + index}")
    return parts


def rebuild(pdf):
    verify(pdf.read_bytes(), PDF_SHA256, f"PDF from {PDF_URL}")
    rows = []
    with TemporaryDirectory() as tmp:
        # Extract the original raster images and ignore their separate masks.
        prefix = Path(tmp) / "page"
        subprocess.run(
            ["pdfimages", "-f", "38", "-l", "40", str(pdf), str(prefix)], check=True
        )
        for i in range(3):
            parts = paragraphs(Path(tmp) / f"page-{2 * i:03}.ppm", i)
            for locale, group in (("us", 1), ("uk", 2)):
                for j, part in enumerate(parts, 1):
                    text = re.sub(r"(\w+)/(\w+)", rf"\g<{group}>", part)
                    text = text.replace("(,)", "," if locale == "us" else "")
                    rows.append({"id": f"t{i + 1}-{locale}-p{j}", "text": text})
    data = "".join(json.dumps(row) + "\n" for row in rows).encode("utf-8")
    verify(data, INPUT_SHA256, "Reconstructed inputs")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pdf", type=Path, default=Path(".cache/deck.pdf"))
    parser.add_argument("--output", type=Path, default=Path(".cache/deck-input.jsonl"))
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if not args.verify_only:
        data = rebuild(args.pdf)
        if not args.output.exists():
            args.output.parent.mkdir(exist_ok=True, parents=True)
            with args.output.open("xb") as file:
                file.write(data)
    verify(args.output.read_bytes(), INPUT_SHA256, str(args.output))
    print(f"Verified 28 Deckert inputs, SHA-256 {INPUT_SHA256}")


if __name__ == "__main__":
    main()
