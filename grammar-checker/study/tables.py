"""Generate the study tables from aggregate results without original evaluation texts."""

import json
from pathlib import Path

ROOT = Path("study/results")
BASES = ("lt-dec", "desktop", "review")
CPU = ("quiet", "assist", "live", "compact", "base")
GPU = ("guard", "fast", "web", "selective", "ensemble")
ALL = BASES + CPU + GPU


def display(n):
    return {
        "lt-inline": "LT + safeguards",
        "lt-dec": "LT Dec",
        "desktop": "Desktop v1",
        "review": "Review v1",
    }.get(n, n.title())


def get(name, folder=ROOT):
    return json.loads((folder / (name + ".json")).read_text())


def record(n):
    if n not in BASES:
        return get(n)

    def old(k):
        return get(k, Path("results"))

    outcomes = old("outcomes")
    tech = outcomes["technical"][n]
    return dict(
        conll14=old(n + "-m2"),
        jfleg=old("standard-" + n)["jfleg"],
        cweb_full=old("standard-" + n + "-full")["cweb_full"],
        web={"clean_changed": outcomes["cweb_full"][n]},
        technical={
            "exact_on_error": tech["exact"],
            "clean_changed": tech["clean_changed"],
        },
        **old("ctseg-" + n),
    )


def table(headers, rows):
    headers = headers.split("|")

    def line(values):
        assert len(values) == len(headers)
        return "| " + " | ".join(str(x) for x in values) + " |"

    return "\n".join(
        [line(headers), line(["---"] + ["---:"] * (len(headers) - 1)), *map(line, rows)]
    )


def pct(v):
    return f"{100 * v:.2f}"


def scores(n, d):
    web = d["cweb_full"]
    return [
        display(n),
        *(pct(d["conll14"][k]) for k in ("precision", "recall", "f05")),
        pct(d["jfleg"]["gleu"]),
        pct(d["macro_m2"]["all"]["f05"]),
        pct(web["correction"]["f05"]),
        pct(web["mean_individual_f05"]),
        pct(web["generic"]["f05"]),
    ]


def alarms(n, d):
    web = d["cweb_full"]
    det = web["detection"]
    fix = web["correction"]
    return [
        display(n),
        det["tp"],
        det["fp"],
        det["fn"],
        pct(det["recall"]),
        pct(fix["precision"]),
        pct(fix["recall"]),
        web["consensus"]["matched"],
        d["web"]["clean_changed"]["count"],
    ]


def controlled(n, d):
    ct = d["paired"]["all"]
    tech = d["technical"]
    return [
        display(n),
        pct(d["macro_m2"]["all"]["recall"]),
        ct["source_changed"],
        ct["exact"],
        ct["control_changed"],
        ct["exact_and_control_preserved"],
        tech["exact_on_error"]["count"],
        tech["clean_changed"]["count"],
    ]


def worker(n):
    v = get(n + "-worker")
    return [
        display(n),
        round(v["artifacts_bytes"] / 1e6, 1),
        round(v["end_bytes"]["VmHWM"] / 1e6, 1),
        round(v["first_reply_ms"]),
        round(v["prefixes"]["p95_ms"], 1),
        round(v["short"]["p50_ms"], 1),
        round(v["short"]["p95_ms"], 1),
        round(v["paragraphs"]["p95_ms"], 1),
    ]


def service(n):
    v = get(n + "-service")
    return [
        display(n),
        round(v["process_peak_rss_kib"] * 1024 / 1e9, 2),
        round(v["peak_allocated_bytes"] / 1e9, 2),
        round(v["peak_reserved_bytes"] / 1e9, 2),
        round(v["short_ms"]["p95"], 1),
        round(v["paragraph_ms"]["p50"], 1),
        round(v["paragraph_ms"]["p95"], 1),
        round(v["paragraph_ms"]["sequential_per_second"], 1),
        round(v["network"]["p95_ms"]) if "network" in v else "—",
    ]


def intervention_rows():
    for k, item in get("paired-web")["systems"].items():
        name = {
            "lightproof": "LibreOffice 26.8",
            "hunspell-lt": "Hunspell + LT 6.8",
        }.get(k, display(k))
        path = Path("results") / f"standard-{k}-full.json"
        report = (
            json.loads(path.read_text())
            if k in {"lightproof", "hunspell-lt"}
            else record(k)
        )
        stats = report["cweb_full"]
        yield [
            name,
            pct(stats["detection"]["recall"]),
            *[pct(stats["correction"][q]) for q in ("precision", "recall", "f05")],
            item["matched"],
            item["changed"],
            f"{item['changes_per_1000_words']['value']:.2f}",
        ]


def documentation_rows():
    edits = get("target-edits")
    for k, item in get("editor-holdout")["systems"].items():
        name = {
            "inline": "Editor",
            "heldout": "Web",
            "lightproof": "LibreOffice 26.8",
            "hunspell-lt": "Hunspell + LT 6.8",
            "harper": "Harper 2.13",
        }.get(k, display(k))
        yield [
            name,
            edits[k]["overlapping_token_change"],
            edits[k]["target_repaired"],
            edits[k]["other_token_changes"],
            *[
                item[x]
                for x in ("exact", "joint", "paired_changed", "untouched_changed")
            ],
        ]


def sahu_scores(systems):
    labels = {
        "editor": "Editor",
        "ensemble": "Ensemble",
        "web": "Web",
        "lt-dec": "LT Dec 25",
    }
    rows = []
    for k in (
        "Grammarly",
        "ProWritingAid",
        "LanguageTool",
        "Ginger",
        "After the Deadline",
        "editor",
        "ensemble",
        "web",
        "lt-dec",
    ):
        v = systems[k]
        cat = v["by_category"]
        rows.append(
            [
                labels.get(k, k),
                "2020" if k not in labels else "2026",
                cat["Syntax Error"],
                cat["Spelling Error"],
                cat["Punctuation Error"],
                cat["Sentence Structure Error"],
                cat["Semantic Error"],
                v["correct"],
                f"{v['accuracy_pct']:.1f}",
            ]
        )
    return table("System|Year|Syntax|Spelling|Punct.|Structure|Meaning|Total|%", rows)


def deckert_scores():
    # Table 2, p. 18. Dedicated products n=2 variants, GPTs n=100 runs per text.
    rows = [
        ["DeepL Write default", "Paper", "64.3", "11.7", "76", "0", "0.61"],
        ["GPT-5", "Paper", "69.4", "0", "69", "0", "0.91"],
        ["GPT-4o mini", "Paper", "60.0", "0", "60", "0", "0.89"],
        ["Wortliga", "Paper", "57.0", "0", "57", "0", "0.90"],
        ["Paperpal", "Paper", "51.0", "0.3", "51", "0", "0.78"],
        ["Grammarly Free", "Paper", "46.3", "0", "46", "28", "0.79"],
        ["Trinka Lite", "Paper", "45.3", "0", "45", "2", "0.78"],
        ["DeepL corrections only", "Paper", "37.0", "0.7", "38", "0", "0.76"],
        ["ProWritingAid", "Paper", "25.3", "0", "25", "25", "0.72"],
    ]
    for n, item in get("deckert")["systems"].items():
        value = f"{item['matched'] / 3:.1f}"
        rows.append(
            [display(n), "Replay", value, "—", value, "—", f"{item['mean_f05']:.2f}"]
        )
    return table("System|Source|Repair %|Deletion %|Target %|Partial %|Det F₀.₅", rows)


def follow_up():
    trial = get("spell-trial")
    scores, controls = [], []
    for name, label in zip(
        ("base", "raw", "ctx", "hybrid", "flash", "critic"),
        ("Ensemble", "+ Hunspell", "+ Context", "+ Hybrid", "Flash", "Flash + Review"),
        strict=True,
    ):
        v = trial[name]
        d = v["deckert"]
        scores.append(
            [
                label,
                v["sahu"],
                v["categories"]["Spelling Error"],
                d["matched"],
                d["hits"],
                d["extra"],
            ]
        )
        c = v["ctseg"]
        controls.append(
            [
                label,
                v["sample"]["changed"],
                v.get("full", {}).get("changed", "—"),
                c["exact"],
                c["control_changed"],
                c["exact_and_control_preserved"],
            ]
        )
    return {
        "spelling": table(
            "System|Sahu / 500|Spelling / 100|Deckert / 300|Detected|Extra", scores
        ),
        "transfer": table(
            "System|Web / 500|Web / 4,335|CT repaired|CT changed clean|CT both",
            controls,
        ),
    }


def generate():
    data = {n: record(n) for n in ALL}
    totals = get("conll-counts")
    for n, r in data.items():
        assert abs(r["conll14"]["f05"] - totals[n]["f05"]) < 0.00011
    expanded = {**data, "lt-inline": record("lt-inline"), "editor": record("editor")}
    return {
        **follow_up(),
        "sahu": sahu_scores(get("sahu")["systems"]),
        "deckert": deckert_scores(),
        "interventions": table(
            "System|Det R|Fix P|Fix R|F₀.₅|Agreed|Changed|Per 1k", intervention_rows()
        ),
        "python": table(
            "System|Hit|Fix|Other|Exact|Joint|Paired|Separate", documentation_rows()
        ),
        "scores": table(
            "Profile|P|R|M²|GLEU|CTSEG|Web|Mean|Web G",
            [scores(n, r) for n, r in expanded.items()],
        ),
        "alarms": table(
            "Profile|Hit|Extra|Miss|Det R|Fix P|Fix R|Agreed|Changed",
            [alarms(n, r) for n, r in expanded.items()],
        ),
        "controlled": table(
            "Profile|Macro R|Touched|Exact|Control|Joint|Tech|Clean",
            [controlled(n, r) for n, r in expanded.items()],
        ),
        "cpu": table(
            "Profile|Files|RAM|Start|Type 95|Short 50|Short 95|Para 95",
            [worker(n) for n in CPU],
        ),
        "gpu": table(
            "Profile|RAM|Alloc|Res.|Short 95|Para 50|Para 95|Req/s|HTTP 95",
            [service(n) for n in GPU],
        ),
        "counts": table(
            "CoNLL system|Hit|Extra|Miss|Changed|M²",
            [
                ["GECToR-2024 *", 1218, 407, 1508, 8, "66.01"],
                ["Vote (7) *", 1217, 237, 1447, 4, "71.76"],
                ["Vote + ranking *", 1269, 243, 1403, 4, "72.76"],
            ]
            + [
                [
                    display(n),
                    *(totals[n][k] for k in ("matched", "extra", "missed", "changed")),
                    pct(r["conll14"]["f05"]),
                ]
                for n, r in data.items()
            ],
        ),
    }


if __name__ == "__main__":
    from re import subn

    doc = Path("study/PAPER.md")
    text = doc.read_text()
    for key, body in generate().items():
        text, count = subn(
            r"(?m)^(\*Table [0-9]+ · " + key + r" · [^\n]+\*\n\n)(?:\|[^\n]*\n)+",
            lambda m, body=body: m[1] + body + "\n",
            text,
        )
        if count != 1:
            raise ValueError(f"Expected one table slot for {key}")
    doc.write_text(text)
