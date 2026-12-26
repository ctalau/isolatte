"""Reassemble paired CoNLL-14 paragraph and sentence requests from official SGML boundaries."""

import io
import json
import re
import tarfile
from pathlib import Path

from bench.data.fetch import conll_data
from bench.run import cases


def compact(text):
    return "".join(text.split())


def paragraphs():
    with tarfile.open(fileobj=io.BytesIO(conll_data()), mode="r:gz") as archive:
        sgml = archive.extractfile("conll14st-test-data/noalt/official-2014.0.sgml").read().decode()
    data = cases("conll14")
    start = 0
    rows = []
    for doc, body in re.findall(r'<DOC nid="(\d+)">(.*?)</DOC>', sgml, re.DOTALL):
        for tag, text in re.findall(r"<(P|TITLE)>\s*([^<>]*?)\s*</\1>", body, re.DOTALL):
            group = []
            raw = compact(text)
            while len(compact("".join(x["text"] for x in group))) < len(raw):
                group.append(data[start])
                start += 1
            sentence_text = " ".join(x["text"] for x in group)
            if compact(sentence_text) != raw:
                raise ValueError(f"Unaligned text at document {doc}, row {start}")
            if tag == "P" and group:
                rows.append(
                    {
                        "id": f"para-{len(rows) + 1:03}",
                        "doc": doc,
                        "text": sentence_text,
                        "sentence_ids": [x["id"] for x in group],
                        "refs": [" ".join(x["refs"][i] for x in group) for i in range(2)],
                    }
                )
    if start != len(data) or len(rows) != 245:
        raise ValueError(f"Aligned {start}/{len(data)} sentences and {len(rows)} paragraphs")
    return rows


def export(rows):
    Path(".cache").mkdir(exist_ok=True)
    Path(".cache/paragraphs-input.jsonl").write_text(
        "".join(json.dumps({"id": r["id"], "text": r["text"]}) + "\n" for r in rows)
    )


def compare(rows, joined, single):
    from collections import Counter

    from bench.run import count, summary

    if single.keys() != {r["id"] for r in rows}:
        raise ValueError("Paragraph prediction IDs differ")
    by_mode = {"paragraph": Counter(), "sentences": Counter()}
    changed = 0
    for row in rows:
        a = single[row["id"]]
        b = " ".join(joined[i] for i in row["sentence_ids"])
        changed += a != b
        by_mode["paragraph"].update(count(row, a))
        by_mode["sentences"].update(count(row, b))
    return dict({mode: summary(v) for mode, v in by_mode.items()}, different_outputs=changed)


def main():
    import argparse

    from bench.run import engine, load_predictions

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("names", nargs="*")
    parser.add_argument("--cached", action="store_true", help="Read .cache/paragraphs-ENGINE.jsonl")
    args = parser.parse_args()
    rows = paragraphs()
    export(rows)
    for name in args.names:
        if not re.fullmatch(r"[a-z0-9_-]+", name):
            parser.error("Use a short lowercase engine name")
        path = Path(f".cache/paragraphs-{name}.jsonl")
        if not args.cached:
            correct = engine(name)
            with path.open("w") as stream:
                for row in rows:
                    print(
                        json.dumps({"id": row["id"], "corrected": correct(row["text"])}),
                        file=stream,
                    )
            del correct
        report = compare(
            rows, load_predictions(Path(f".cache/{name}.jsonl")), load_predictions(path)
        )
        dest = Path(f"results/paragraphs-{name}.json")
        dest.parent.mkdir(exist_ok=True)
        dest.write_text(json.dumps(report, indent=2) + "\n")
        print(name, report["sentences"]["f05"], report["paragraph"]["f05"], flush=True)


if __name__ == "__main__":
    main()
