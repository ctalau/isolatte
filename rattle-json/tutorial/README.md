# Build and prove a JSON parser in five lessons

Start with a byte and end with a parser that can tell an object key from a
string value, preserve the spelling of a number, and reject extra input.
Each lesson has a working checkpoint. Read its contract, predict the result
on the examples, then ask Rattle to prove it. You can edit one checkpoint
without completing the others first.

## Video lessons

You can watch without installing anything. Each chapter follows a small example
through the code, the proof and the terminal output. The videos use Kokoro
narration and a simulated terminal drawn from Vim buffers and recorded command
output. Long builds are cut. Each MP4 includes chapters and English captions.
If your player needs a separate caption file, download the matching SRT.

| Written lesson | Question | New proof technique | Video | Captions |
|---|---|---|---|---|
| [1. Setup](#1-setup) | Which bytes count as whitespace? | A total function and a postcondition | [MP4 · 6:58](videos/Rattle-Lesson-01.mp4) | [SRT](videos/Rattle-Lesson-01.srt) |
| [2. Booleans](#2-booleans) | Can a parser reject too much? | Equivalence and a deliberate proof failure | [MP4 · 4:34](videos/Rattle-Lesson-02.mp4) | [SRT](videos/Rattle-Lesson-02.srt) |
| [3. Strings](#3-strings) | What makes a byte sequence a JSON string? | Unicode witnesses, induction and a loop invariant | [MP4 · 19:09](videos/Rattle-Lesson-03.mp4) | [SRT](videos/Rattle-Lesson-03.srt) |
| [4. Objects](#4-objects) | Why does `{}` work while `{"a":"b",}` fails? | A stack of pending grammar symbols | [MP4 · 5:33](videos/Rattle-Lesson-04.mp4) | [SRT](videos/Rattle-Lesson-04.srt) |
| [5. Full JSON](#5-full-json) | Which event list does a nested document describe? | Soundness and completeness by derivation | [MP4 · 8:39](videos/Rattle-Lesson-05.mp4) | [SRT](videos/Rattle-Lesson-05.srt) |

Run all commands from `rattle-json/`. The [lesson script](lesson) compiles
the selected crate under the name used by its AnTT imports. Lessons 3 and
4 share their scanner through relative symlinks. Editing a shared file
changes both lessons. Lesson 5 builds the [actual parser](../src/main.rt).

## 1. Setup

Use x86-64 Linux with AVX2, Bash, curl, GNU tar, zstd and Python 3.
If `rattle-run` is already on your path, skip the download. Otherwise
these commands install the [unofficial prebuilt toolchain](https://github.com/mikamika06/rattleup/releases/tag/rattle-3237c1496)
in an ignored directory. The download is about 925 MB. This route trusts
the compiler and recorded library proofs from that distribution. The
checksum pins the archive used for this tutorial. See the [build notes](../README.md#using-upstream-bazel-rules)
for the source bootstrap route to the final parser.

```sh
mkdir -p build/tools
curl -fL -o build/tools.tar.zst \
  https://github.com/mikamika06/rattleup/releases/download/rattle-3237c1496/rattle-x86_64-linux.tar.zst
echo '71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f  build/tools.tar.zst' | sha256sum -c -
tar --zstd -xf build/tools.tar.zst --strip-components=1 -C build/tools
export PATH="$PWD/build/tools/bin:$PATH"
```

Open the [first function](01-setup/src/main.rt). In Rattle, `#[total]`
asks the checker to prove that a function terminates and does not panic.
The `ensures` clause describes its return value. The compiler checks the
claim for every possible byte.

```rust
#[total]
fn space(b: u8) -> bool
    ensures { result ≡ specs.space b }
{
    match b {
        b' ' | b'\n' | b'\r' | b'\t' => true,
        _ => false,
    }
}
```

The [specification](01-setup/specs/Lib.antt) uses AnTT, Rattle's proof
language. It treats the byte as a natural number and names the four ASCII
codes allowed by JSON.

```text
space b = eqb b 32 || eqb b 9 || eqb b 10 || eqb b 13
```

`eqb` computes a Boolean. The `≡` in the contract states an equality to
prove. The [proof file](01-setup/proofs/Lib.antt) imports `auto` to discharge
the four matching cases and the fallback. Run the proof and executable.

```sh
tutorial/lesson 1 && build/lesson-1
# space=true comma=false
```

The script always passes `--proved`. The output beginning with `Verified`
means the theorem and verdict steps succeeded. The second line comes from
`main`, which uses `#[unconfined]` to do I/O. We will keep that boundary
outside the functional claims throughout the tutorial.

**Try it.** Add `b'\x0c'` to the successful arm. Form feed is whitespace
in some languages, but JSON excludes it. Predict which byte contradicts
the postcondition, rebuild, then undo the change.

## 2. Booleans

[Checkpoint 2](02-booleans/src/main.rt) accepts exactly the bytes for
`true` and `false`. First decide what to return. A single Boolean cannot
distinguish a valid `false` from a spelling mistake. `Option<bool>` gives
us a third result, `None`.

```sh
tutorial/lesson 2
printf '%s' false | build/lesson-2    # false
printf '%s' tru   | build/lesson-2    # invalid
printf 'true\n'   | build/lesson-2    # invalid
```

The trailing newline is deliberate. At this stage we recognize one exact
literal. We add surrounding whitespace in lesson 3.

Here is the first of the two contracts.

```text
ensures yes { (result ≡ Some true) ↔ (input.now ≡ [ 116, 114, 117, 101 ]) }
```

`input.now` is the mathematical list behind the borrowed slice. Read the
four numbers as ASCII `t r u e`. Read `↔` twice.

* Left to right, returning `Some true` guarantees that the whole input was
  `true`. Even `true!` would violate this guarantee.
* Right to left, the exact spelling forces `Some true`. A parser that
  rejects every input fails this direction.

The `no` clause does the same for `false`. All other inputs must give
`None` because both successful alternatives are ruled out. The implementation
compares complete slices with byte literals. [The proof](02-booleans/proofs/Lib.antt)
uses `with_lists` for the connection between slice comparison and list equality.

**Break the proof.** In `parse`, change the body of the `false` branch
to `Some(true)`. Leave the clauses alone. Rebuild and search the diagnostics
for `returns-clause-yes` and `returns-clause-no`. The very same input,
`false`, refutes one direction of each claim. Restore `Some(false)` and
check again. This is a useful way to test whether a contract is strong enough.

## 3. Strings

In the [video](videos/Rattle-Lesson-03.mp4), start at **1:45** to read the
Unicode spec, **8:50** to follow the scanner diagrams, or **16:18** to see
why the loop and the recursive scan agree. At **13:00**, watch the fourth
hex digit decide whether a closing quote can finish a string.

The next checkpoint recognizes one Boolean or quoted string, with optional
JSON whitespace. It returns a token kind. We'll attach byte ranges in lesson 5.
Try these before opening the implementation.

```sh
tutorial/lesson 3
printf 'true\n'             | build/lesson-3  # true
printf '%s' '"雪"'          | build/lesson-3  # string
printf '%s' '"\u96EA"'      | build/lesson-3  # string
printf '%s' '"\uABC"'       | build/lesson-3  # invalid
printf '"\xed\xa0\x80"'     | build/lesson-3  # invalid
printf '%s' '"\uD800"'      | build/lesson-3  # string
```

### Model the bytes first

Why do the last two examples differ? Start with [Unicode.antt](shared/specs/Unicode.antt).
A Unicode scalar is a number from 0 to 0x10FFFF excluding the surrogate
range 0xD800 through 0xDFFF. The function `bytes` specifies the shortest
encoding for each scalar. Integer division removes low bits, and `% 64`
selects a group of six bits. A continuation byte adds 128 to that group.

| Scalar range, excluding surrogates | Leading byte | Continuation bytes |
|---|---|---|
| 0..127 | `c` | 0 |
| 128..2047 | `192 + c / 64` | 1 |
| 2048..65535 | `224 + c / 4096` | 2 |
| 65536..1114111 | `240 + c / 262144` | 3 |

Work through `雪`, U+96EA. The high group is 9, the middle group is
27 and the low group is 42. Add the prefixes and you get 233, 155, 170,
or `E9 9B AA`. The quotes each add one ASCII byte.

```text
UTF8 bs = (cs : List ℕ) × Text cs × (bs ≡ encode cs)
```

Here `×` packages evidence. A proof supplies a list of code points `cs`,
evidence that each is a scalar, and a proof that their encoding equals
the input. Overlong encodings cannot supply this witness. Neither can
`ED A0 80`, which would require the excluded scalar U+D800.

### Prove that the library check answers our question

The scanner calls `std::str::from_utf8`. Its contract uses Rattle's
[core UTF-8 model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/core/specs/Text/Utf8.antt).
Our job is to connect the two definitions. Read `same` in
[Unicode.antt](shared/specs/Unicode.antt) as an induction proof.

```text
same : (cs : List ℕ) → encode cs ≡ encode_all cs
same [] = refl
same (c ∷ cs) = ap (λ rest. bytes c ++ rest) (same cs)
```

For the empty list, both sides compute to `[]`, so reflexivity (`refl`)
suffices. For a head `c` and tail `cs`, the single-scalar formulas compute
identically. The induction hypothesis `same cs` equates the remaining
bytes. `ap` applies the same function to both sides, prepending the bytes
of `c`. The lemmas `to-core` and `from-core` transfer scalar evidence.
Finally `valid` and `witness` prove both implications between our predicate
and the library's. This lets us reuse the library's verified validator.

### Recognize JSON syntax

Read [the transition rules](shared/specs/Scan.antt) next to
[the scanner](shared/src/scanner.rt). First turn the two Boolean comparisons
into prefix states. Reading `t` leaves `T`, which requires `r`. Only the
final `e` emits `Yes`. In `Idle` we also skip lesson 1's four whitespace
bytes. Inside `Text` a space is data and an unescaped newline is illegal.

Trace the ASCII spelling `"\u96EA"` by hand.

| Byte read | What happens next |
|---|---|
| opening quote | enter `Text` |
| backslash | enter `Escape` |
| `u` | enter `Hex1` |
| `9`, `6`, `E`, `A` | visit `Hex2`, `Hex3`, `Hex4`, then `Text` |
| closing quote | emit `Quoted` and return to `Idle` |

An escaped `\uD800` consists entirely of ASCII bytes. The escape syntax
requires four hex digits and leaves them undecoded, as permitted by
[RFC 8259 section 8.2](https://www.rfc-editor.org/rfc/rfc8259.html#section-8.2).
A missing quote or unfinished escape leaves the scanner outside `Idle` at EOF.

The [loop invariant](shared/proofs/Scan.antt) is the bridge from the
mutable loop to the recursive specification.

```text
scan now.mode now.out now.b-iterator ≡ scan Idle [] now.text.now
```

On entry, both sides have the same arguments. Each iteration performs
one specified transition and shortens the unread suffix. At EOF the left
side reduces to the specified result for the final mode. A bad transition
reduces it to `None` immediately. The `utf8` contract on `tokens` combines
this proof with the encoding proof. Success with a particular token list
is equivalent to valid UTF-8 and a scan yielding exactly that list.

[The literal parser](03-strings/src/main.rt) checks for exactly one token
of an allowed kind. The scanner already knows braces, colons and commas
for the next lesson. They cannot pass [the single-token rule](03-strings/specs/Lib.antt).

**Try it.** Predict what happens for `"a" "b"`. The scanner succeeds with
two quoted tokens. The literal parser rejects them. Now try `"a\q"` and
find the state where scanning fails.

## 4. Objects

Reuse the scanner unchanged. Restrict the language for this exercise to
a single object with string keys and string values. This checkpoint returns
whether the grammar accepts. It teaches stack order before we introduce
output events.

```sh
tutorial/lesson 4
printf '%s' '{}'                  | build/lesson-4  # object
printf '%s' '{"k":"v","x":"y"}'   | build/lesson-4  # object
printf '%s' '{"k":"v",}'          | build/lesson-4  # invalid
printf '%s' '{"k":true}'          | build/lesson-4  # invalid
```

Start from this grammar, where `quoted` means a single `Quoted` token.

```text
Object  → '{' First
First   → '}' | quoted Separator Value Tail
Key     → quoted Separator Value Tail
Separator → ':'
Value   → quoted
Tail    → '}' | ',' Key
```

Each alternative begins with a terminal. Look at that token and the
leftmost pending symbol to choose one rule. [The specification](04-objects/specs/Lib.antt)
puts the next symbol on the left. Trace `{"k":"v"}`.

| Consumed | Pending symbols, next first |
|---|---|
| nothing | `Object` |
| `{` | `First` |
| `"k"` | `Separator Value Tail` |
| `:` | `Value Tail` |
| `"v"` | `Tail` |
| `}` | empty |

[The implementation](04-objects/src/main.rt) pops the **last** element of
a vector. After reading the key, push `Tail`, then `Value`, then `Separator`.
The next pop now asks for a colon. The contract of `pop` expresses that
relationship with `reverse`. [The invariant](04-objects/proofs/Invariants/Stack.antt)
states that finishing from the reversed vector and unread tokens gives
the same answer as starting with `[ Object ]` and all tokens.

Both sides must finish together. An empty stack with tokens left rejects
`{}{}`. An empty input with `Tail` pending rejects `{"k":"v"`.

**Try it.** Why have both `First` and `Key`? Change `stack.push(Key)`
after a comma to `stack.push(First)`. Now a closing brace could follow a
comma. Rattle rejects the change because the specified successor is `Key`.
Restore the push before continuing.

## 5. Full JSON

Now build the [complete parser](../src/main.rt). Keep the two loops
from lessons 3 and 4. Change what they carry and what they promise.

```sh
tutorial/lesson 5
printf '%s' '{"k":[-1.0e2,true]}' | build/lesson-5
```

```text
StartObject 0 1
Key 1 4
StartArray 5 6
Number 6 12
True 13 17
EndArray 17 18
EndObject 18 19
```

### Extend the scanner

Add `null` using the same prefix technique as `false`. Add the square
brackets to `Idle`. For each token, record its start and exclusive end
byte offsets. Compare [lesson 3](shared/src/scanner.rt) with
[the full DFA](../src/dfa.rt) and [the new scanner loop](../src/lexer.rt).

Numbers pose a new problem. A string ends when we consume its closing quote.
A number can end when we see a byte that belongs to another token. In
`-1.0e2,` the scanner visits `Minus → Int → Dot → Fraction → Exp → Power`.
At the comma, `NumberEnd` emits the number over `[6,12)`. The scanner
then processes byte 12 again in `Idle` and emits a comma over `[12,13)`.
The loop advances its index just once. At EOF, `finish` accepts `Power`
but rejects `Exp`, which still needs a digit or a sign followed by digits.

The [lexical derivation](../specs/Words.antt) captures this distinction.
Compare the tails of the `token` and `number` rules. The latter leaves
`b ∷ bs` unread. [The restart proof](../proofs/Scanner.antt) shows that the
implementation can combine these two operations into one loop iteration.

### Make the stack handle nesting

In [the production table](../specs/Lib.antt), let `Value` begin any JSON
value. A colon now leaves `Value ObjectTail` pending. Consuming `[` replaces
`Value` with `ArrayHead`. Follow the same example, still reading the
logical stack from the left.

| Consumed | Pending | Event |
|---|---|---|
| `{` | `ObjectHead` | `StartObject` |
| `"k"` | `Separator` | `Key` |
| `:` | `Value ObjectTail` | none |
| `[` | `ArrayHead ObjectTail` | `StartArray` |
| `-1.0e2` | `ArrayTail ObjectTail` | `Number` |
| `,` | `Value ArrayTail ObjectTail` | none |
| `true` | `ArrayTail ObjectTail` | `True` |
| `]` | `ObjectTail` | `EndArray` |
| `}` | empty | `EndObject` |

`ObjectTail` stays on the stack throughout the array. This is how the
parser knows where to resume without a recursive call. In `predict`,
`ArrayHead` admits an immediate close or reuses `value` and schedules
`ArrayTail` after it. After a comma, `Value` is mandatory. As in lesson 4,
this distinction rules out trailing commas.

### Prove the exact output

Return `Option<Vec<Spanned>>`. The grammar decides whether a quoted token
is a `Key` or a `StringValue`. Its `label` function transfers the token's
range to the event, and punctuation such as a colon emits nothing.

Read the definition of `JSON` in [specs/Lib.antt](../specs/Lib.antt).
It requires a UTF-8 witness, a lexical derivation producing some token list,
and a grammatical derivation from `[ Value ]` producing exactly the claimed
events. The public contract recovers lesson 2's two directions, now for
every possible list `es`.

```text
(result ≡ Some es) ↔ specs.JSON input.now es
```

Follow [Grammar.antt](../proofs/Grammar.antt) in this order.

1. **Soundness.** Given a successful run, use `first` to extract its first
   production. Induct on the remaining tokens to construct the rest of the
   derivation. A successful empty run requires no pending symbols.
2. **Completeness.** Induct on the derivation instead. Each expansion gives
   the rule to use. Generalize over an existing output prefix so the
   induction hypothesis still applies after emitting the first event.
   `append_assoc` joins that prefix with the remaining events.
3. **Rejection and ranges.** `rejects` uses both directions to show that
   `None` is equivalent to there being no derivation. `ordered` carries
   the lexer's span bounds through the grammar, allowing gaps for skipped
   punctuation. [The return proofs](../proofs/Lib.antt) apply these
   results to the implementation.

The `#[total]` parser has no input preconditions. Its guarantees depend
on Rattle's [trusted base and resource assumptions](../README.md#what-the-proof-establishes).
The machine checks the formal grammar. Comparing that grammar with the
RFC and testing the CLI are separate checks.

**Try it.** Change the label for a key to `StringValue` in `predict`.
The accepted language would stay the same. The proof fails because the
resulting list differs from the one derived by the grammar.

### Check the whole tutorial

```sh
python3 tutorial/check.py
# With an existing JSONTestSuite checkout, also run the required y_ and n_ cases
python3 tutorial/check.py --suite /path/to/JSONTestSuite
```

[The check script](check.py) proves each checkpoint before running its
examples, then invokes the [full regression suite](../test.py). If an
exercise left an intentional mistake behind, the first failed proof
identifies the checkpoint to revisit.
