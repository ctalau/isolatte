# From DTD declarations to a verified Rattle validator

This experiment checks XML element content against a DTD. Start with
[book.dtd](book.dtd) and its generated [Schema.antt](specs/Schema.antt).
Each declaration stays beside the equation that describes it.

~~~text
-- <!ELEMENT book (title, chapter+)>
element E_book = seq (tag E_title) (plus (tag E_chapter))
-- <!ELEMENT title (#PCDATA)>
element E_title = star pcdata
-- <!ELEMENT chapter (title?, (p | br)*)>
element E_chapter = seq (optional (tag E_title)) (star (alt (tag E_p) (tag E_br)))
-- <!ELEMENT p (#PCDATA | br)*>
element E_p = star (alt pcdata (tag E_br))
-- <!ELEMENT br EMPTY>
element E_br = EMPTY
~~~

Read the book rule from left to right. A book needs one title followed by
one or more chapters. A chapter can omit its title. After the optional title,
paragraphs and breaks can appear in any order. The prefix E_ identifies XML
names, and tag means one direct child with that name.

## Run it

From this directory, Node.js alone can print the spec. The translator has no
package dependencies.

~~~sh
node translate.mjs book.dtd
~~~

For the executable, put rattle-run on PATH. The tested toolchain is
[Anthropic Rattle 3237c1496](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
on x86-64 Linux. The build uses Bash and Node.js 24. The XML adapter uses
Python 3 and the standard library.

~~~sh
./build.sh book.dtd
python3 validate.py book book.xml
# valid

echo '<book><title/></book>' | python3 validate.py book
# invalid
~~~

Supply the root name explicitly because a set of element declarations
doesn't specify the document element. The validator exits 0 for valid
and 1 for invalid. Diagnostics go to stderr. Building another DTD replaces
the generated files in this directory. Run ./build.sh book.dtd to restore
the example. [second.sh](second.sh) shows how to build a different DTD in
a temporary copy without changing the example.

## What gets translated

[translate.mjs](translate.mjs) reads element declarations into small trees.
The parser follows the XML grammar. The printer walks the same tree directly.
The separate [automaton.mjs](automaton.mjs) compiles the tree for execution.

| DTD | AnTT | Meaning |
|---|---|---|
| (a,b) | seq | Both in order |
| (a\|b) | alt | Either alternative |
| a? | optional | Zero or one |
| a* | star | Zero or more |
| a+ | plus | One or more |
| (#PCDATA) | star pcdata | Any number of character-data chunks |
| EMPTY | EMPTY | No content, even whitespace or comments |
| ANY | ANY | Text and any declared children |

The reference semantics in [Model.antt](specs/Model.antt) describe what
remains after reading one child. This is a regular expression derivative.
The nullable function asks whether we could close the element right now.

| Children read in a book | Remaining model | Can close? |
|---|---|---|
| none | (title, chapter+) | no |
| title | chapter+ | no |
| title, chapter | chapter* | yes |
| title, chapter, title | reject | no |

The compiler gives each reachable remaining model a state number.
[generate.mjs](generate.mjs) writes candidate transitions to
[table.rt](src/table.rt) and [Table.antt](specs/Table.antt). The example
uses nine states and eight input symbols. A child token requires one
transition. The implementation buffers the input and uses linear space.

## What Rattle proves

The public validator in [main.rt](src/main.rt) has a total contract for
every parent and finite child list. It returns exactly the Boolean obtained
by interpreting the parent’s generated equation. Equality covers acceptance
and rejection. The document function requires a nonempty collection of
element records and validates every one, including leaves.

1. [Certificate.antt](proofs/Certificate.antt) checks the initial model,
   the final bit and each state/token transition by reduction. The example
   has 72 transition cases. Each refl is accepted only when the two sides
   compute to the same model.
2. [Lib.antt](proofs/Lib.antt) proves agreement for lists of arbitrary length.
   With no remaining children, use the final bit. With one child and a tail,
   use the induction hypothesis on the tail and the transition certificate
   to replace the next state with the derivative.
3. [Invariants.antt](proofs/Invariants.antt) connects the two mutable loops
   to their recursive specifications. For example, finishing from the current
   state and unread children gives the same answer as starting afresh.
   The build passes --proved to check the contracts, obligations and proofs.

To see why the certificate matters, run ./negative.sh. It changes **both**
candidate tables to reject a title at the start of a book. They still agree
with one another. Rattle rejects the proof because the DTD requires the
remaining model to be chapter+.

## Scope and trust boundary

The supported input is a UTF-8 collection of deterministic ELEMENT declarations
with ASCII XML names, comments, forward references, nested groups, recursion,
mixed content and the operators above. All referenced elements must be declared.
The compiler rejects competing transitions, including some redundant nested
repetitions. The byte protocol allows at most 252 names. The generated case
tables are intended for small schemas.

This is an element-content validator. It rejects ATTLIST, entity and notation
declarations, parameter entities, conditional sections and other unsupported
DTD syntax. XML attributes are rejected. The adapter allows a bare DOCTYPE
with a matching name and refuses internal subsets and external identifiers.
It never loads an external DTD.

[validate.py](validate.py) uses Expat to check XML structure and emit one
record per element in closing order. A record contains the parent token,
its direct children and a zero terminator. Character data, XML whitespace
and miscellaneous markup have distinct tokens. The adapter checks names,
root and XML syntax. The Rattle program checks the records.

The theorem starts at typed records and ends at the Boolean result.
It depends on Rattle's trusted toolchain and resource assumptions. It assumes
the DTD translation, token naming, XML reader and wire decoding are faithful.
It does not prove that the records form an XML tree or that the reference
semantics implement the entire XML standard. Compare the small generated
schema with the input and use the independent XML tests below to check these
boundaries.

## Reproduce the checks

~~~sh
./build.sh book.dtd
node test.mjs
python3 test.py   # requires lxml for the independent libxml2 comparison
./second.sh       # build and prove a different, recursive DTD with ANY
./negative.sh     # expect a proof error in a temporary copy
~~~

The example matched libxml2 on 1,332 documents. The comparisons include
all child sequences of length zero through three over six example inputs
for each declared parent, plus mixed text, comments, CDATA and nested errors.
