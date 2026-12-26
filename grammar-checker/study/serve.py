"""Loopback HTTP inference for segmented paragraphs and the serial network probe."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from time import perf_counter


def handler(check):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/probe":
                return self.send_error(404)
            length = self.headers.get("Content-Length", "")
            if not length.isdecimal() or not 1 <= int(length) <= 65536:
                return self.send_error(413)
            try:
                texts = json.loads(self.rfile.read(int(length)))
            except (UnicodeError, ValueError):
                return self.send_error(400)
            if (
                not isinstance(texts, list)
                or not 1 <= len(texts) <= 64
                or not all(isinstance(s, str) and len(s) <= 4096 for s in texts)
            ):
                return self.send_error(400)
            buf = json.dumps(check(texts)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(buf)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(buf)

    return Handler


def load(name, terms):
    from study.guard import PROFILES as FILTERED
    from study.guard import Filtered
    from study.hosted import PINS, PROFILES, Hosted

    service = Filtered() if name in FILTERED else Hosted()
    count, policy = (PROFILES | FILTERED)[name]
    for model in list(PINS)[:count]:
        service.add(model)
    if name in FILTERED:
        service.gate = json.loads(Path(f"study/results/{name}-gate.json").read_text())
    return lambda sentences: service.check(sentences, policy, terms)


def probe(name, url):
    import requests

    from bench.paragraphs import paragraphs
    from bench.run import cases

    ps = paragraphs()
    sources = {x["id"]: x["text"] for x in cases("conll14")}
    results = []
    with requests.Session() as session:
        for index in [0, 1] + list(range(0, 245, 5)):
            query = [sources[key] for key in ps[index]["sentence_ids"]]
            start = perf_counter()
            response = session.post(url, json=query, timeout=10)
            response.raise_for_status()
            output = response.json()
            ms = (perf_counter() - start) * 1000
            if len(output) != len(query):
                raise ValueError("Invalid response length")
            results.append([index, ms, output])
    Path(f".cache/net-{name}.json").write_text(json.dumps(results[2:]))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "profile", choices=["fast", "ensemble", "selective", "web", "guard"]
    )
    cli.add_argument("--term", action="append", default=[])
    cli.add_argument("--probe", metavar="URL")
    args = cli.parse_args()
    if args.probe:
        probe(args.profile, args.probe)
    else:
        with HTTPServer(
            ("127.0.0.1", 8902), handler(load(args.profile, args.term))
        ) as server:
            server.serve_forever()
