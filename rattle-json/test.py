"""Black-box tests for the Rattle parser. No third-party dependencies."""

import argparse
from pathlib import Path
import random
import subprocess


STRINGS = [
    b'""', b'"a"', '"雪😀"'.encode(), br'"\"\\\/\b\f\n\r\t"',
    br'"\u0000\uAbCd"', br'"\uD834\uDD1E"', br'"\ud800"', br'"\udfff"',
]
SCALARS = [
    ("True", b"true"), ("False", b"false"), ("Null", b"null"),
    *(("String", s) for s in STRINGS),
    *(("Number", n) for n in [
        b"0", b"-0", b"12", b"-0.123", b"1E9", b"2e+00", b"-32.1E-07",
        b"1e9999", b"9" * 1000,
    ]),
]


def generate(rng, depth):
    """Construct the document and its expected events together, before parsing."""
    if not depth or rng.randrange(3) == 0:
        yield rng.choice(SCALARS)
        return
    obj = rng.choice([True, False])
    yield ("StartObject", b"{") if obj else ("StartArray", b"[")
    for i in range(rng.randrange(5)):
        if i:
            yield None, b","
        if obj:
            yield "Key", rng.choice(STRINGS)
            yield None, b":"
        yield from generate(rng, depth - 1)
    yield ("EndObject", b"}") if obj else ("EndArray", b"]")


def valid_cases():
    for scalar in SCALARS:
        yield [scalar]
    # Preserve duplicate keys. Non-ASCII text makes byte and character offsets differ.
    yield [
        (None, b" \t\r\n"), ("StartObject", b"{"), ("Key", '"雪"'.encode()),
        (None, b": "), ("StartArray", b"["), ("EndArray", b"]"), (None, b","),
        ("Key", '"雪"'.encode()), (None, b":"), ("String", br'"\u96ea"'),
        ("EndObject", b"}"), (None, b"\n"),
    ]
    rng = random.Random(8259)
    for _ in range(100):
        parts = []
        for token in generate(rng, 6):
            parts.append((None, rng.choice([b"", b"\r", b" \t", b"\n"])))
            parts.append(token)
        yield parts
    yield [("StartArray", b"[")] * 10000 + [("EndArray", b"]")] * 10000


def invalid_cases():
    yield from [
        b"", b" \t\r\n", b"\xef\xbb\xbf{}", b"\fnull", b"null\xc2\xa0",
        b"null true", b"{}[]", b"1\x00", b"//comment\n0", b"/* */0",
        b"nu", b"nulL", b"True", b"FALSE", b"falsee", b"tru", b"fals",
        b"NaN", b"Infinity", b"+1", b"-", b"--1", b"01", b"-00", b"0x1",
        b".1", b"1.", b"1.e2", b"1e", b"0E-", b"1e+", b"- 1", b"1e2.3",
        b"'", b"'text'", b'"', b'"a\\', br'"\x20"', br'"\v"', br'"\Uabcd"',
        br'"\u"', br'"\u12"', br'"\u123"', br'"\u123x"', br'"\"',
        b'"\x80"', b'"\xc0\xaf"', b'"\xed\xa0\x80"', b'"\xf4\x90\x80\x80"',
        b'"\xe2\x82"', b"null\xff",
        b"]", b"[", b"[}", b"[,]", b"[1,]", b"[,1]", b"[1,,2]", b"[0 1]",
        b"[truefalse]", b"[1:2]", b"[[]", b"[{}]]", b"[" * 10000,
        b"}", b"{", b"{]", b"{1:2}", b"{a:2}", b'{"a"}', b'{"a":}',
        b'{"a"::1}', b'{"a":false,}', b'{"a":0 "b":1}', b'{"a":0,1:2}',
        b'{"a":[1,{"b":2]}', b'{"a":{}}false',
    ]
    for control in range(32):
        yield b'"a' + bytes([control]) + b'b"'


def run(binary, data):
    proc = subprocess.run([binary], input=data, capture_output=True, timeout=15)
    if proc.returncode:
        raise AssertionError(f"{data[:120]!r} exited {proc.returncode}, {proc.stderr[:500]!r}")
    return proc.stdout


def check(binary, data, expected):
    actual = run(binary, data)
    if actual != expected:
        pos = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b),
                   min(len(actual), len(expected)))
        raise AssertionError(
            f"{bytes(data[:120])!r} gave unexpected output at byte {pos}\n"
            f"expected {bytes(expected[pos:pos + 100])!r}\ngot {actual[pos:pos + 100]!r}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--suite", type=Path, help="root of a JSONTestSuite checkout")
    args = parser.parse_args()
    binary = args.binary.resolve()
    for valid, parts in enumerate(valid_cases(), 1):
        data, events = bytearray(), bytearray()
        for kind, raw in parts:
            start = len(data)
            data.extend(raw)
            if kind:
                events.extend(f"{kind} {start} {len(data)}\n".encode())
        check(binary, data, events)
    for invalid, data in enumerate(invalid_cases(), 1):
        check(binary, data, b"invalid\n")
    print(f"Passed {valid} exact event checks and {invalid} rejection checks")

    if args.suite:
        for prefix in ("y", "n"):
            paths = sorted((args.suite / "test_parsing").glob(f"{prefix}_*.json"))
            if not paths:
                parser.error(f"no {prefix}_ fixtures under {args.suite}/test_parsing")
            for path in paths:
                output = run(binary, path.read_bytes())
                if not output or (output == b"invalid\n") != (prefix == "n"):
                    raise AssertionError(f"{path.name} gave {output[:120]!r}")
            print(f"Passed {len(paths)} JSONTestSuite {prefix}_ cases")


if __name__ == "__main__":
    main()
