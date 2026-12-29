# Native DITA DTD models

This experiment compares Rust, Blood and handwritten x86-64 assembly for
DTD content-model validation and attribute lookup. Assembly and Rust were
within 1% on the DITA-OT corpus. Blood took about 10% longer.

The compiler and shared parser are adapted from
[ctalau/utils](https://github.com/ctalau/utils/tree/5b5be0edfe3853269704446ea46cb47463aee1c6/scripts/dita-dtd-validator)
with the native backends added here. The MIT license is included.

## Generate the models

Use Node 24.2+ and DITA-OT 4.2.4. From the repository root, run these
commands in Bash. If you already have the unpacked release, set OT to its
root directory and skip the download and extraction.

```sh
cd dtd-validator-throughput/native-backends
work=$(mktemp -d)
curl -fLsS https://github.com/dita-ot/dita-ot/releases/download/4.2.4/dita-ot-4.2.4.zip -o "$work/dita.zip"
echo "d8f66d3d2ddd628398b79b0eccb10acc2a28c54206b958f629cd54c6795eeb88  $work/dita.zip" | sha256sum -c - && unzip -q "$work/dita.zip" -d "$work"
export OT="$work/dita-ot-4.2.4"
node native/generate.mjs "$OT" /tmp/dita-model
(cd /tmp/dita-model && blood build model --release --emit staticlib -o libmodel.a)
cc -c /tmp/dita-model/model.S -o /tmp/dita-model/model.o
```

The standalone generator emits Blood source, a Blood package manifest, GNU
assembly for Linux x86-64, and shared metadata as JSON. It uses the existing
DTD flattener and DFA minimizer. Each library implements the same C ABI.
Link one at a time. All arguments and results are uint32_t.

| Function | Result |
| --- | --- |
| dtd_step(state, element) | Next state or 65535 on rejection |
| dtd_final(state) | 1 for an accepting state, 0 otherwise |
| dtd_attr(list, attribute) | Declaration index or 65535 if undeclared |

Use only valid state and list indices from the matching model. Assembly
assumes trusted row indices. Never feed 65535 back as a state. The metadata
maps public IDs to shell rows. Each row holds element kinds, start states,
attribute list indices (null means emptyAlist), required counts and entities.
Names are indexed by their position in elems and attrs. The host supplies
XML parsing, name resolution, attribute value checks and diagnostics.

## Compare native validation

Install Anomaly Blood 0.0.26, Rust 1.97.0 with Cargo, GNU binutils and a C
compiler on Linux x86-64. From this directory run

```sh
node native/bench.mjs "$OT"
```

Pass a second directory to replace the default docsrc corpus. The script
generates the models, builds three optimized native validators in
rust/target/native, checks every DFA transition, accepting flag and attribute
lookup, then compares per-document error counts and messages. The native
executables share the Rust XML validator and its metadata.

Each of nine samples per backend reads all .dita and .ditamap files into
memory, warms up once, then times 50 complete validation passes with messages
disabled. The order rotates between samples. Times exclude compilation,
process startup and file I/O. Throughput includes the parser and ABI costs.
Rust uses its original binary search for transitions and linear scan for
attributes. Blood and assembly binary-search both tables. Blood uses
ASCII-encoded static strings to avoid copying large byte array literals on
each call. Assembly reads packed little-endian 16-bit pairs directly.

## Observed results

The [original samples](samples.csv) are sorted within each backend.
On an AMD EPYC 9V45 Linux VM pinned to one logical CPU with taskset, the
DITA-OT 4.2.4 docsrc corpus contained 376 documents (2.085 MiB). All three
backends accepted 359 and produced identical diagnostics for the other 17.

| Backend | Median per corpus | Range | Throughput |
| --- | ---: | ---: | ---: |
| Rust 1.97.0 | 8.133 ms | 7.78–9.45 ms | 256.4 MiB/s |
| Blood 0.0.26 | 8.944 ms | 8.54–10.45 ms | 233.1 MiB/s |
| x86-64 assembly | 8.082 ms | 7.67–9.55 ms | 258.0 MiB/s |

Assembly's 0.6% median advantage over Rust was smaller than run-to-run
variation. Blood took about 10% longer than Rust. This comparison measures
these specific implementations and their integration with the shared parser.
