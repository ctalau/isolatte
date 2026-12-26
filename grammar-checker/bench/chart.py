"""Generate the common-sample chart from the same aggregates as TABLES.md."""

from html import escape
from pathlib import Path

from bench.tables import SYSTEMS, get


def chart():
    engines = [
        "lightproof",
        "hunspell",
        "hunspell-lt",
        "lt-dec",
        "harper",
        "mediapipe",
        "luna",
        "desktop",
        "review",
    ]
    series = []
    for name in engines:
        c = get(f"standard-{name}")["cweb"]["consensus"]
        w = get(name)["corpora"]["cweb"]
        series.append((c["matched"] / c["gold"], w["clean_changed"] / w["clean"], SYSTEMS[name]))
    output = [
        """<svg xmlns="http://www.w3.org/2000/svg" width="926" height="456" viewBox="0 0 926 456">
<title>Repairs and changes on the shared CWEB sample</title>
<desc>Percentages on 207 agreed edits and 1,249 sentences left untouched by both annotators. Each scale starts at zero.</desc>
<rect width="926" height="456" rx="8" fill="#f7f9fb"/>
<g font-family="DejaVu Sans, sans-serif" fill="#172b3e" font-size="15">
<text x="24" y="34" font-weight="bold">CWEB sample</text>
<text x="24" y="57" fill="#4a6074" font-size="13">2,000 sentences</text>
<text x="236" y="34" font-weight="bold" fill="#006962">Agreed edits recovered</text>
<text x="236" y="57" fill="#4a6074" font-size="13">Of 207 edits · higher is better</text>
<text x="592" y="34" font-weight="bold" fill="#944505">Untouched sentences changed</text>
<text x="592" y="57" fill="#4a6074" font-size="13">Of 1,249 sentences · lower means fewer edits</text>
<path d="M24 74 H902" stroke="#cfdae2"/>"""
    ]
    for i, (fixed, changed, label) in enumerate(sorted(series, reverse=True)):
        y = 105 + i * 40
        output.append(f'<text x="24" y="{y}">{escape(label)}</text>')
        for x, value, color in [(236, fixed, "#00857e"), (592, changed, "#bf641b")]:
            # Both columns share a 0–100 percent scale.
            output.append(
                f'<rect x="{x}" y="{y - 13}" width="238" height="14" rx="2" fill="#e1e8ed"/>'
            )
            output.append(
                f'<rect x="{x}" y="{y - 13}" width="{238 * value:.2f}" height="14" rx="2" fill="{color}"/>'
            )
            output.append(f'<text x="{x + 304}" y="{y}" text-anchor="end">{value:.1%}</text>')
    return "\n".join(output + ["</g>", "</svg>", ""])


if __name__ == "__main__":
    Path("results/cweb.svg").write_text(chart())
