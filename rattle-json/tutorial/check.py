"""Build each proof and check the observable examples. Run from any directory."""
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
root = here.parent
cases = {
    1: [(b"", "space=true comma=false")],
    2: [(b"true", "true"), (b"false", "false"), (b"tru", "invalid"),
        (b"true!", "invalid"), (b"true\n", "invalid"), (b"", "invalid")],
    3: [(b"true\n", "true"), (b" false", "false"), (b'""', "string"),
        ('"雪😀"'.encode(), "string"), (br'"\u96EA"', "string"),
        (br'"\uD800"', "string"), (br'"\uABC"', "invalid"),
        (br'"\x41"', "invalid"), (b'"a\nb"', "invalid"), (b'"a" "b"', "invalid"),
        (b'"\xc0\x80"', "invalid"), (b'"\xed\xa0\x80"', "invalid"),
        (b'"\xf4\x90\x80\x80"', "invalid"), (b'"\xe9\x9b"', "invalid")],
    4: [(b'{}', "object"), (b'{"k":"v"}', "object"),
        (br' { "a" : "b", "c": "\u96EA" } ', "object"),
        (b'{"k":true}', "invalid"), (b'{"k":{}}', "invalid"),
        (b'{"a":"b",}', "invalid"), (b'{"a":"b"', "invalid"),
        (b'{"a" "b"}', "invalid"), (b'{}{}', "invalid")],
    5: [(b'{"k":[-1.0e2,true]}',
         "StartObject 0 1\nKey 1 4\nStartArray 5 6\nNumber 6 12\n"
         "True 13 17\nEndArray 17 18\nEndObject 18 19")],
}

for lesson, examples in cases.items():
    subprocess.run([here / "lesson", str(lesson)], check=True)
    binary = root / "build" / f"lesson-{lesson}"
    for data, expected in examples:
        actual = subprocess.run([binary], input=data, stdout=subprocess.PIPE,
                                check=True, timeout=10).stdout
        if actual != (expected + "\n").encode():
            raise AssertionError(f"lesson {lesson}, {data!r}: got {actual!r}, expected {expected!r}")
    print(f"Lesson {lesson} passed {len(examples)} examples", flush=True)

subprocess.run([sys.executable, root / "test.py", binary, *sys.argv[1:]], check=True)
