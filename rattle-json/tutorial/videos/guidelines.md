# Making the Rattle lessons

Design for someone watching on the couch. They may know what JSON looks like
and still be seeing Rattle, AnTT and formal proofs for the first time.
They should be able to follow the lesson without a terminal, a second screen
or a finger on the pause button.

## Give the viewer time to read

- Begin with a concrete question and an input small enough to remember.
  Return to that input as the code, spec and proof take turns explaining it.
- Show the project tree and explain why you are opening each file. Use a
  full Vim window with syntax highlighting, line numbers and a visible path.
  Keep short files whole. For longer files, scroll through overlapping
  windows so the viewer can see where a function starts and what surrounds it.
  Avoid isolated line extracts, including for shell scripts.
- Stop scrolling before explaining a line. Highlight the part under discussion
  and keep the enclosing code visible. Give the viewer a moment to locate it.
  Leave another beat after a question or a difficult step.
- Use the relaxed pace of lesson 2 as a starting point. When a lesson has more
  ideas, give them more time and chapter markers. Cut compilation waits and
  repetitive typing. Keep the time to read a result.

## Teach the notation as it comes up

1. Say the question in ordinary language. Explain what information goes in
   and what answer or evidence should come out.
2. Pause Vim for a diagram. Break the expression into meaningful pieces.
   Read each unfamiliar symbol aloud and show what it does on a small example.
   For instance, split a list at `c ∷ cs`, follow the recursive call down to
   `[]`, then join the bytes with `++` on the way back.
3. Put the spec and source side by side for one decision. A double quote in
   Rattle and byte 34 in AnTT should lead to the same action. Explain what
   `ensures` asks the checker to establish for all inputs.
4. Return to the file. Let viewers recognize the expression they just worked
   through and explain how it contributes to the larger proof. For a loop,
   show what changes each iteration and what stays true.

## Draw the state machine

- Explain what a state remembers, what the label on an arrow consumes, and
  what action the transition performs. Distinguish modes from actions such
  as emitting a token or rejecting input.
- Start with one path. Keep node positions stable while tracing bytes. Mark
  the current byte, the arrow taken and the resulting state together.
  Explain each state, including self-loops and the end-of-input rule.
- Trace a successful input and a nearby failure. For example, stop in
  `Hex4` after three digits and ask what a closing quote would do. Pause
  before revealing the answer. Show the full map once the paths are familiar.
- Return to the matching branches in Vim, then run the examples. Explain the
  command, its input and its actual output. Say which layer rejected a bad
  input and what the proof guarantees beyond those examples.

## Check the recording

Use Kokoro narration. A simulated terminal is fine. Use the actual project
files and recorded command results. Watch for clipped code, missing glyphs,
overlapping labels, and highlights that get ahead of the voice. Check that
captions, chapter markers and the runtime in the tutorial match the final cut.
