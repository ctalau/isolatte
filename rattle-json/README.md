# Build a verified JSON parser in Rattle

**[Watch the five lessons](tutorial/README.md#video-lessons)** or [build along](tutorial/README.md#1-setup).
Each checkpoint builds an executable and checks its proof. The final lesson uses this directory.

| Lesson | Build | Learn |
|---|---|---|
| [1. Setup](tutorial/README.md#1-setup) | A JSON whitespace classifier | Run Rattle and read an AnTT postcondition |
| [2. Booleans](tutorial/README.md#2-booleans) | A parser for `true` and `false` | Prove both directions and diagnose a broken proof |
| [3. Strings](tutorial/README.md#3-strings) | Quoted strings and escapes | Model UTF-8 and prove a scanner loop correct |
| [4. Objects](tutorial/README.md#4-objects) | Objects with string keys and values | Implement grammar rules with a stack |
| [5. Full JSON](tutorial/README.md#5-full-json) | Nested JSON with exact event ranges | Prove soundness, completeness and span bounds |

## The finished parser

[`parse`](src/main.rt) accepts a byte slice and returns `Option<Vec<Spanned>>`.
A successful parse gives the structure of one complete UTF-8 JSON text in
document order. Each event carries a half-open byte range into the original
input. For instance, the CLI prints the following events for `{"k":[-1.0e2,true]}`.

```text
StartObject 0 1
Key 1 4
StartArray 5 6
Number 6 12
True 13 17
EndArray 17 18
EndObject 18 19
```

The bytes at `[6,12)` spell `-1.0e2`. This preserves precision, escape spelling,
member order and duplicate keys. String and key spans include their quotes.
The other event names are `String`, `False` and `Null`. Commas, colons and
whitespace have no events. The CLI reads stdin to EOF, prints `invalid` on
a parse failure and exits 0 for either parse result. A read error exits 1.

The implementation validates UTF-8, scans tokens and uses an explicit stack
for nesting. With amortized constant-time vector pushes, it takes linear time
and linear space in the input size. It buffers the document and does no
floating-point conversion or string unescaping.

## Build and check

Run these commands in `rattle-json/` on x86-64 Linux with AVX2. The tested
compiler is [Anthropic Rattle at 3237c1496](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56).
The crate name must be `rattle_json` because AnTT imports use that name.

### Using a prebuilt toolchain

With [rattleup's unofficial Linux release](https://github.com/mikamika06/rattleup/releases/tag/rattle-3237c1496)
unpacked and its `bin/` directory on `PATH`, run

```sh
mkdir -p build
rattle-run --proved --name rattle_json --build-only -o build/rattle_json .
printf '%s' '{"k":[-1.0e2,true]}' | build/rattle_json
python3 test.py build/rattle_json
```

Keep `--proved` enabled. It runs the theorem and verdict steps for this crate.
This route trusts the distributed compiler and the recorded proof results for
the logic and standard library. The tested archive was
`rattle-x86_64-linux.tar.zst` with SHA-256
`71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f`.
The compiler's SHA-256 was
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.

### Using upstream Bazel rules

Follow the [upstream bootstrap instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
and use Bazel 9.3.1 or Bazelisk. Set `RATTLE` to the inner directory that
contains `MODULE.bazel` and `build/rattle`.

```sh
RATTLE=/absolute/path/to/rattle/rattle
bazel build --override_module=rattle="$RATTLE" //:rattle_json
python3 test.py bazel-bin/rattle_json
```

A plain build checks the dependencies too. For the faster Bazel build tested
here, prepare a fresh upstream checkout at the pinned revision with
`rattle-bazel-setup "$RATTLE"` from the same prebuilt release and add
`--define checked=take` to the build. This reuses the upstream library and
logic results. Bazel still verifies this parser.

### Conformance tests

[`test.py`](test.py) only needs Python 3. It checks exact event sequences and
offsets, including generated documents and 10,000 nested arrays, and checks
rejection of malformed input. To include [JSONTestSuite](https://github.com/nst/JSONTestSuite),
point it at a checkout of the suite.

```sh
git clone https://github.com/nst/JSONTestSuite.git build/JSONTestSuite
git -C build/JSONTestSuite checkout 1ef36fa01286573e846ac449e8683f8833c5b26a
python3 test.py build/rattle_json --suite build/JSONTestSuite
```

The verified executable passed 122 exact event tests, 109 rejection tests,
95 required acceptances and 188 required rejections. The suite's `i_` cases
leave behavior to the implementation and are excluded from those counts.

## What the proof establishes

For every input byte slice `b` and event list `es`, the public `#[total]`
contract in [src/main.rt](src/main.rt) establishes

```text
parse(b) = Some(es)  ⇔  JSON(b, es)
parse(b) = None      ⇔  no es satisfies JSON(b, es)
```

It also proves that every successful event span is nonempty, ordered,
non-overlapping and within the original byte slice. The parser has no caller
preconditions. The totality checks cover termination and absence of panics
subject to Rattle's resource assumptions.

[`JSON`](specs/Lib.antt) requires valid UTF-8, a [lexical derivation](specs/Words.antt)
over the complete byte sequence, and a leftmost grammar derivation from
`Value` over exactly those tokens. Each grammar production specifies the event,
if any, for the terminal it consumes. These relations define correctness
without referring to the implementation's mutable vectors or its loops.

1. [Scanner.antt](proofs/Scanner.antt) proves that each successful scan gives a
   lexical derivation by induction on the remaining bytes. Induction on a
   derivation proves the converse. A number may end just before the current
   byte. The proof shows that restarting on that byte in the idle state
   processes it exactly once.
2. [Grammar.antt](proofs/Grammar.antt) proves soundness by induction on the
   tokens and completeness by induction on the grammar derivation. Both
   arguments allow an arbitrary prefix of events already emitted. The span
   proof transfers bounds through each production, including punctuation
   which contributes no event.
3. [Invariants.antt](proofs/Invariants.antt) relates each loop to its functional
   model on the remaining input. The Rattle stack holds pending symbols in
   reverse order, so popping the last element implements a leftmost expansion.
   [Lib.antt](proofs/Lib.antt) applies the theorems to the return value of the
   actual byte parser.

### Relation to RFC 8259

The mapping below is a human review of the formal specification against
[RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html). The machine proof
establishes agreement with the checked-in AnTT definitions.

- [The lexical rules](specs/Dfa.antt) skip only space, tab, LF and CR between
  tokens. Literal states consume exactly `true`, `false` and `null`.
- Strings reject raw C0 controls. Each backslash requires a simple JSON escape
  or `u` followed by four hex digits. Whole-input UTF-8 validation rules out
  malformed raw characters. An escaped lone surrogate remains a valid spelling
  under [section 8.2](https://www.rfc-editor.org/rfc/rfc8259.html#section-8.2).
  An initial byte order mark is rejected.
- Numbers allow an optional minus and either zero or a nonzero digit followed
  by digits. A decimal point and an exponent each require digits, with an
  optional sign immediately after the exponent marker. A second integer digit
  after a leading zero starts another token. No production allows two adjacent
  values, so `01` fails.
- An array head allows `]` or a first value. Each comma in an array tail
  requires another value. An object head allows `}` or a string key, and
  each subsequent comma requires a key. The separator requires a colon and
  then a value. Only a matching closer leaves its container, and the empty
  derivation requires both the pending symbols and the input to be exhausted.

The crate adds no axioms or unchecked modules. The functional claim covers
`parse`. The stdin/stdout wrapper is tested separately. The [Rattle threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
describes the trusted compiler, checker, library, caches and machine model,
including known limitations and possible aborts on resource exhaustion.
