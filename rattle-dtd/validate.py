"""Use Expat for XML syntax and the proved Rattle executable for content."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from xml.parsers import expat

BUILD = Path(__file__).resolve().parent / "build"


def records(xml, root, names):
    """Emit (parent, immediate children..., 0) in closing-tag order."""
    symbols = {name: i for i, name in enumerate(names, 1)}
    text, space, misc = range(len(names) + 1, len(names) + 4)
    output = bytearray()
    stack = []

    def doctype(name, system, public, internal):
        if system is not None or public is not None or internal:
            raise ValueError("use a separate schema and omit the document's DTD")
        if name != root:
            raise ValueError("wrong DOCTYPE name")

    def start(name, attrs):
        if attrs:
            raise ValueError("no attributes declared in this DTD subset")
        if name not in symbols:
            raise ValueError("undeclared element " + name)
        token = symbols[name]
        if stack:
            stack[-1].append(token)
        elif name != root:
            raise ValueError("expected root " + root)
        stack.append(bytearray([token]))

    def end(name):
        output.extend(stack.pop())
        output.append(0)

    def event(token):
        if stack:
            stack[-1].append(token)

    def characters(data):
        event(text if data.strip(" \t\r\n") else space)

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = doctype
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = characters
    parser.CommentHandler = lambda comment: event(misc)
    parser.ProcessingInstructionHandler = lambda target, data: event(misc)
    # Even an empty CDATA section counts as content.
    parser.StartCdataSectionHandler = lambda: event(text)
    parser.Parse(xml, True)
    return output


def validate(xml, root):
    names = json.loads((BUILD / "tokens.json").read_text())
    try:
        data = records(xml, root, names)
    except (ValueError, expat.ExpatError) as error:
        return False, str(error)
    result = subprocess.run([BUILD / "dtd"], input=data, capture_output=True)
    if result.returncode == 0 and result.stdout == b"valid\n":
        return True, ""
    if result.returncode == 1 and result.stdout == b"invalid\n":
        return False, "element content does not match the DTD"
    raise RuntimeError(f"validator failed (exit {result.returncode})")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", help="expected XML document element")
    cli.add_argument("file", type=argparse.FileType("rb"), nargs="?", default=sys.stdin.buffer)
    args = cli.parse_args()
    ok, detail = validate(args.file.read(), args.root)
    if detail:
        print(detail, file=sys.stderr)
    print("valid" if ok else "invalid")
    sys.exit(0 if ok else 1)
