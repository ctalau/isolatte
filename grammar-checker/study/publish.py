"""Publish the Markdown study and its CWEB chart as a linked PDF."""

import html
import re
from pathlib import Path
from urllib.parse import urljoin

from reportlab.lib.colors import HexColor
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

from study.tables import display, record

BASE = "https://github.com/ctalau/isolatte/blob/codex/low-latency-grammar/grammar-checker/study/"
DOC = Path("study")
INK = "#152D3B"
GREEN = "#006B60"
COPPER = "#AF5029"
TEXT = "#223C49"
MUTED = "#4C6270"
WHITE = "#FFFFFF"
PAPER = "#F0F5F5"
WIDTH, HEIGHT = 612, 842
X = 46
W = WIDTH - 2 * X


def fonts():
    folder = Path("/usr/share/fonts/truetype/dejavu")
    for short, long in [("Sans", "DejaVuSans"), ("Serif", "DejaVuSerif")]:
        for suffix, ext in [("", ""), ("B", "-Bold")]:
            pdfmetrics.registerFont(
                TTFont(short + suffix, str(folder / (long + ext + ".ttf")))
            )
        pdfmetrics.registerFontFamily(short, normal=short, bold=short + "B")


def chart(c):
    # Draw once in graphic coordinates, with PDF and SVG backends.
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1040" height="424" viewBox="0 0 520 212" role="img" aria-labelledby="title">',
        '<title id="title">Coverage versus intervention risk on 6,845 CWEB test sentences</title>',
        '<rect width="520" height="212" fill="white"/>',
    ]

    def label(x, y, s, color=MUTED, size=8, bold=False, anchor="start"):
        c.setFillColor(HexColor(color))
        c.setFont("SansB" if bold else "Sans", size)
        draw = {
            "start": c.drawString,
            "end": c.drawRightString,
            "middle": c.drawCentredString,
        }[anchor]
        draw(x, 212 - y, s)
        svg.append(
            f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="DejaVu Sans,sans-serif" font-size="{size}" font-weight="{700 if bold else 400}" fill="{color}">{html.escape(s)}</text>'
        )

    def line(x, y, a, b):
        c.setStrokeColor(HexColor("#D7E2E4"))
        c.setLineWidth(0.55)
        c.line(x, 212 - y, a, 212 - b)
        svg.append(f'<path d="M{x} {y}L{a} {b}" stroke="#D7E2E4" stroke-width=".55"/>')

    label(6, 11, "Agreed edits recovered (%)", INK, 9, True)
    label(513, 207, "Unchanged controls modified (%)", INK, 9, True, "end")
    for value in range(0, 51, 10):
        y = 173 - 3 * value
        line(30, y, 507, y)
        label(22, y + 3, str(value), anchor="end")
    for value in range(0, 31, 5):
        x = 30 + 15.9 * value
        label(x, 187, str(value), anchor="middle")
    points = [
        ("lt-dec", MUTED, 7, 3),
        ("review", MUTED, 7, -4),
        ("guard", GREEN, 6, 2),
        ("quiet", COPPER, 6, 8),
        ("editor", GREEN, -7, 2),
        ("lt-inline", MUTED, 7, 5),
        ("selective", GREEN, -5, -9),
        ("live", COPPER, 6, 10),
        ("fast", GREEN, 7, 2),
        ("ensemble", GREEN, 7, 3),
        ("compact", COPPER, -7, -6),
    ]
    for name, color, dx, dy in points:
        r = record(name)
        x = 30 + 1590 * r["web"]["clean_changed"]["rate"]
        y = 173 - 300 * r["cweb_full"]["consensus"]["recall"]
        c.setFillColor(HexColor(color))
        c.circle(x, 212 - y, 3.8, stroke=0, fill=1)
        svg.append(f'<circle cx="{x}" cy="{y}" r="3.8" fill="{color}"/>')
        label(
            x + dx, y + dy, display(name), color, 8, True, "start" if dx > 0 else "end"
        )
    for x, s, color in [
        (255, "CPU", COPPER),
        (303, "GPU", GREEN),
        (350, "Baselines", MUTED),
    ]:
        label(x, 11, s, color, 8, True)
    (DOC / "results/overview.svg").write_text("\n".join(svg + ["</svg>"]) + "\n")


def rich(s):
    s = html.escape(s, quote=False)
    s = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        lambda m: f'<link href="{urljoin(BASE, m[2])}" color="{GREEN}">{m[1]}</link>',
        s,
    )
    return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)


def build_table(c, lines, top, scale):
    rows = [
        [s.strip().replace("**", "") for s in row.strip("|").split("|")]
        for row in lines
    ]
    just = ["right" if key.endswith(":") else "left" for key in rows.pop(1)]
    size = 8.65 * scale
    w = [
        max(pdfmetrics.stringWidth(s, "SansB", size) for s in col) + 13
        for col in zip(*rows, strict=True)
    ]
    extra = W - sum(w)
    w = [v + extra * (v / sum(w) if extra < 0 else 1 / len(w)) for v in w]
    size = min(
        [size]
        + [
            (v - 9) * size / max(1, pdfmetrics.stringWidth(s, "SansB", size))
            for row in rows
            for v, s in zip(w, row)
        ]
    )
    step = 16.95 * scale
    top -= 1
    for i, row in enumerate(rows):
        fill = INK if i == 0 else (PAPER if i % 2 else WHITE)
        c.setFillColor(HexColor(fill))
        c.rect(X, top - step, W, step, stroke=0, fill=1)
        x = X
        for j, (s, width) in enumerate(zip(row, w, strict=True)):
            c.setFillColor(
                HexColor(
                    WHITE
                    if not i
                    else GREEN
                    if j == 0 and s in ("Editor", "Ensemble")
                    else TEXT
                )
            )
            c.setFont("SansB" if not i or j == 0 else "Sans", size)
            y = top - step / 2 - size * 0.35
            if just[j] == "right":
                c.drawRightString(x + width - 6, y, s)
            else:
                c.drawString(x + 6, y, s)
            x += width
        top -= step
    c.setStrokeColor(HexColor("#C4D5D5"))
    c.setLineWidth(0.5)
    c.line(X, top, X + W, top)
    return top - 11


def page(c, body, num, total, scale):
    c.setFillColor(HexColor(GREEN))
    c.setFont("SansB", 8.4)
    c.drawString(X, 810, "ISOLATTE   /   LANGUAGE TECHNOLOGY")
    c.setFillColor(HexColor(MUTED))
    c.setFont("Sans", 8)
    c.drawRightString(X + W, 810, "RESEARCH STUDY     ·     26 DEC 2026")
    c.setStrokeColor(HexColor("#CEDCDF"))
    c.setLineWidth(0.65)
    c.line(X, 798, X + W, 798)
    c.line(X, 45, X + W, 45)
    c.setFillColor(HexColor(MUTED))
    c.drawString(X, 29, "ENGLISH GRAMMAR CHECKING     /     CPU AND HOSTED INFERENCE")
    c.drawRightString(X + W, 29, f"{num:02d}   /   {total:02d}")
    y = 784
    for part in body.strip().split("\n\n"):
        p = part.strip()
        if p.startswith("|"):
            y = build_table(c, p.splitlines(), y, scale)
            continue
        if p.startswith("!["):
            c.saveState()
            c.translate(X, y - 212)
            chart(c)
            c.restoreState()
            y -= 220
            continue
        font, size, leading, color, gap = "Serif", 10.65, 15.2, TEXT, 9
        if p.startswith("# "):
            font, size, leading, color, gap = "SansB", 24, 28, INK, 9
            p = p[2:]
        elif p.startswith("## "):
            font, size, leading, color, gap = (
                ("SansB", 18.1, 23, INK, 11)
                if num != 1
                else ("SansB", 12, 16, GREEN, 4)
            )
            p = p[3:]
        elif p.startswith("### "):
            font, size, leading, color, gap = "SansB", 12, 16, GREEN, 5
            p = p[4:]
        elif p.startswith("*Table"):
            font, size, leading, color, gap = "SansB", 9.1, 12, GREEN, 6
            p = re.sub(r"^\*(Table \d+) · [a-z]+ · ", r"\1   /   ", p[:-1])
        elif p.startswith("*") and not p.startswith("**") and p.endswith("*"):
            font, size, leading, color, gap = "Sans", 8.65, 12.4, MUTED, 11
            p = p[1:-1]
        elif p.startswith(("Isolatte research", "[Model and LLM")):
            font, size, leading, color, gap = "Sans", 9.2, 13, MUTED, 12
        para = Paragraph(
            rich(p),
            ParagraphStyle(
                "part",
                fontName=font,
                fontSize=size * scale,
                leading=leading * scale,
                textColor=HexColor(color),
            ),
        )
        _, h = para.wrap(W, HEIGHT)
        para.drawOn(c, X, y - h)
        y -= h + gap * scale
    return y


def publish(
    source="PAPER.md",
    dest="Grammar-checking-2026.pdf",
    title="English grammar checking under desktop and GPU constraints",
):
    import io

    fonts()
    pages = (DOC / source).read_text().split("\n---\n")
    output = Canvas(str(DOC / dest), pagesize=(WIDTH, HEIGHT), invariant=True)
    output.setTitle(title)
    output.setAuthor("Isolatte research")
    for i, body in enumerate(pages, 1):
        for factor in range(105, 79, -1):
            if page(Canvas(io.BytesIO()), body, i, len(pages), factor / 100) >= 52:
                break
        else:
            raise ValueError(f"Page {i} overfull")
        print(i, factor, round(page(output, body, i, len(pages), factor / 100)))
        output.showPage()
    output.save()


if __name__ == "__main__":
    publish()
