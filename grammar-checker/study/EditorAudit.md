# Do these suggestions help the writer?

## Review of every proposed change on CWEB controls

[Paired comparisons](PairedWeb.md) identify 4,335 sentences left unchanged by both CWEB annotators. The selected Editor and a specially configured LanguageTool produced 204 and 188 changed sentence outputs on these inputs. The latter uses the same client rules and suppresses LanguageTool’s general dictionary check. We show the results for the stock snapshot separately in [the earlier sample](WebAudit.md).

Two AI copy editors received the complete list of 384 unique source ID and proposed text pairs, with source context and inline word differences. Both read the same list in deterministic SHA-256 order with engine IDs hidden. They worked in separate sessions without reading the first audit or each other’s labels. Eight shared outputs appear once and are credited to both. The judgment is about the complete proposal. A change to a name or the meaning counts as harmful even if some other part helps.

| Label | Criterion | Editor C / D | Protected LT C / D |
|---|---|---:|---:|
| H | Introduces an error or unjustified change in meaning | 40 / 37 | 36 / 33 |
| F | Corrects a clear defect | 61 / 68 | 59 / 59 |
| O | Either version acceptable, including stylistic preferences | 90 / 87 | 81 / 84 |
| U | Insufficient context to decide | 13 / 12 | 12 / 12 |

Reviewers C and D agreed in 341 of 384 cases across the four labels, Cohen’s κ = 0.834. For Editor they agreed on 36 harmful and 57 helpful proposals, with 41 harmful under the more inclusive “either reviewer” rule. For protected LT the corresponding figures are 33, 51 and 36. Per 1,000 words of these controls, this gives 0.48–0.55 and 0.44–0.48 harmful interventions respectively as the decision rule varies. These ranges are a sensitivity analysis. They have no confidence interpretation.

This is a census of two systems’ changed controls in this benchmark. Both reviewers may share model biases. Web snippets lack context, and informal language, names, hyphenation and punctuation are particularly difficult to judge. Neither reviewer is a human end user. Even an optional suggestion may be distracting. Errors introduced on already flawed inputs are outside this review. A controlled editor trial should record dismissals per thousand words, harmful edits on a separately human-adjudicated sample, accepted corrections, subsequent undo and time to finish a task.

[Per-pair judgments](results/editor-labels.json) · [Aggregates](results/editor-audit.json) · [Rebuild the blinded list and verify the judgments](audit_editor.py). The map keys include a hash of the source ID, input and prediction. A changed prediction invalidates the corresponding judgment.

## Character replay

The [stress test](typing_replay.py) invokes the real inline checker after every character of all 1,020 technical inputs as though a 250 ms pause followed every keystroke. It immediately repeats the completed check, then dismisses the first suggestion if any. This intentionally overstates how often normal typing pauses. The fake transport replays frozen GPU outputs for full inputs and returns unknown fragments unchanged. It measures requests and cache behavior. It cannot say which early requests would have produced visible warnings.

* There were 198 early sentence submissions across 149 inputs and 114,924 unfinished prefixes. Terminal punctuation can be ambiguous, especially within names and dotted identifiers.
* The 1,020 final calls submitted 1,020 units. No immediate repeat caused a submission. The 1,019 unsplit inputs matched their offline results. One quoted sentence with a trailing attribution was segmented differently, so we excluded it from equality and dismissal checks.
* All 304 immediate single-suggestion dismissals preserved the remaining edits. The dismissal key combines exact sentence text, occurrence number, span, rule and proposed change. Revising that sentence, or changing the order of identical sentences, can bring back the suggestion.
* Local client p95 was 0.014 ms on unfinished prefixes, 29.4 ms on completion and 0.051 ms on repeat checks. Peak process RSS was 68.0 MiB including the replay data. These figures exclude display, debounce, transport and model time. [Client measurements](results/typing-replay.json)

## Measuring time to visible feedback

The [Tk probe](visible.py) enters an unfinished sentence in a real window on a virtual display, then inserts the final period. Time starts at that insertion and stops after the result has been applied to Tk and Tk’s pending drawing tasks have run. It includes the editor’s 250 ms debounce, 25 ms polling interval, request, model execution, checking local rules and rendering. Physical display scanout and user perception are outside this timer. Use two warm-ups and every tenth item in blind ID order. Each trial replaces the whole buffer. No background concurrency or queue load is simulated.

We connected through an authenticated RunPod HTTPS proxy to a Community RTX A4500 at USD 0.19/hour. A persistent HTTP session supplied the transport to the actual inline checker. The ordinary client connects to loopback and can be used via an authenticated tunnel. Its transport and routing will differ.

| Elapsed time in milliseconds | n | p50 | p95 | p99 |
|---|---:|---:|---:|---:|
| Period to UI result, including no suggestion | 102 | 567 | 773 | 866 |
| Period to an actual underline | 20 | 589 | 733 | 810 |
| HTTP request and reply, including server processing | 102 | 292 | 483 | 589 |

All 102 corrected previews matched the isolated offline predictions. Only 20 checks produced a suggestion. The small positive sample makes that tail latency particularly uncertain. The Python process peaked at 84.68 MiB including the Tk app, timing code, HTTP adaptor and test data. This excludes the display server and remote service. The UI trace and the paragraph test in section 8 use different GPUs, requests and routes. One cannot subtract their quantiles to estimate network overhead. [Recorded measurements](results/visible.json)

For this route, suggest changes after completing a sentence. An underline that takes three quarters of a second to arrive can interrupt a writer who has already moved on. A nearby private inference host is a priority for a pilot. Keep the same data controls and repeat this trace at realistic concurrency before setting a response time guarantee.
