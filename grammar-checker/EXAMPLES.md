# Technical proofreading examples

Actual outputs on the 100 original [technical cases](bench/data/technical.jsonl). Each engine appears once per case. The first row shows the input. Each subsequent row groups engines that produced the same complete string. An alternative change can be linguistically valid. The primary metric accepts only the reference string. See [settings](RESULTS.md) and [totals](TABLES.md#short-original-cases). No custom vocabulary was loaded.

[Agreement](#agreement) · [Article](#article) · [Clean Articles](#clean-articles) · [Clean Context](#clean-context) · [Clean Literal](#clean-literal) · [Clean Syntax](#clean-syntax) · [Clean Terminology](#clean-terminology) · [Confusion](#confusion) · [Mechanics](#mechanics) · [Number](#number) · [Possessive](#possessive) · [Preposition](#preposition) · [Spelling](#spelling) · [Verb Form](#verb-form) · [Verb Tense](#verb-tense)

## Agreement

### tech-025

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Why does both replicas have the same identifier?</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe |
| Exact repair | <code>Why do both replicas have the same identifier?</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>Why do both replicas have the same identifiers?</code> | RoBERTa INT8 |

### tech-028

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>There is two ways to disable telemetry in Isolatte.</code> | None |
| Exact repair | <code>There are two ways to disable telemetry in Isolatte.</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>There is two ways to disable telemetry in Isolate.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13 |
| Other change | <code>There are two ways to disable telemetry in Isolate.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25 |
| Other change | <code>There are two ways to disable telemetry in Isolatte:</code> | Google MediaPipe |

### tech-042

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Each of the nightly builds include debug symbols.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8 |
| Exact repair | <code>Each of the nightly builds includes debug symbols.</code> | Google MediaPipe, GPT-6 Luna, RoBERTa INT8 |
| Other change | <code>Each of the nightly builds include the debug symbols.</code> | Kotoshu CC |

### tech-063

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The list of supported encodings appear below the preview.</code> | Harper 2.13, Isolatte Research |
| Exact repair | <code>The list of supported encodings appears below the preview.</code> | LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The list of supported encoding appear below the preview.</code> | LibreOffice 26.8, Hunspell 1.7.2 |
| Other change | <code>The list of supported encoding appears below the preview.</code> | Hunspell + LT 6.8 |
| Other change | <code>The list of supported encodings appear under the preview.</code> | Kotoshu CC |

### tech-088

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The logs that Priya attached yesterday shows three retries.</code> | LanguageTool 6.8, LanguageTool Dec 25, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>The logs that Priya attached yesterday show three retries.</code> | Google MediaPipe, GPT-6 Luna |
| Other change | <code>The logs that Oriya attached yesterday shows three retries.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>The logs that Pica attached yesterday shows three retries.</code> | Harper 2.13 |

## Article

### tech-001

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Oxygen now displays a warning when a XML declaration is malformed.</code> | Hunspell 1.7.2 |
| Exact repair | <code>Oxygen now displays a warning when an XML declaration is malformed.</code> | LibreOffice 26.8, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-039

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The model returned an one-word answer on the second attempt.</code> | Hunspell 1.7.2 |
| Exact repair | <code>The model returned a one-word answer on the second attempt.</code> | LibreOffice 26.8, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-061

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Open a SSH tunnel before you start the debugger.</code> | LibreOffice 26.8, Hunspell 1.7.2, Google MediaPipe, Proofbird INT8 |
| Exact repair | <code>Open an SSH tunnel before you start the debugger.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, OGrammar INT8, Kotoshu CC |

### tech-071

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Can you attach screenshot of the settings panel?</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Isolatte Desktop, Proofbird INT8, OGrammar INT8 |
| Exact repair | <code>Can you attach a screenshot of the settings panel?</code> | Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8, Kotoshu CC |
| Other change | <code>Can you attach the screenshot of the settings panel?</code> | Harper 2.13 |

### tech-086

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Each response includes an URL that expires after ten minutes.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Google MediaPipe, Isolatte Desktop, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>Each response includes a URL that expires after ten minutes.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8 |

## Clean Articles

### tech-002

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The example uses a one-time code to verify the device.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The example uses one-time code to verify the device.</code> | Kotoshu CC |

### tech-009

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>You need a USB cable and an SD card for the recovery procedure.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-011

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Use a UUID as the primary key for each record.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>Use a QUID as the primary key for each record.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>Use a UUID as the primary key from each record.</code> | Kotoshu CC |

### tech-022

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>I filed an issue against a utility that ships with the SDK.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>I filed an issue against a utility that ships with the SD.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |

### tech-023

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>An error in the CSS can hide a perfectly valid HTML element.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-030

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>An HTTPS request can still return a 404 response.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>An HTTP request can still return a 404 response.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>A HTTPS request can still return a 404 response.</code> | Kotoshu CC |

### tech-032

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The CLI prints a JSON object for each matching row.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>The CL prints a SON object for each matching row.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |

### tech-050

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>A European mirror serves most of our nightly builds.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-069

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>We expose an API for uploading a single PDF at a time.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-084

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The upload may take an hour on a slow connection.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

## Clean Context

### tech-010

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The effect of the new cache was most visible on older laptops.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The effect of the new cache was most visible in the older laptops.</code> | Kotoshu CC |

### tech-015

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Check the logs first, then restart the service.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-027

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>If you're offline, your edits stay on this device.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-036

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>There are two tabs, and their labels are easy to confuse.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-041

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>It's a temporary workaround, and we know its limitations.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-047

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The test checks whether the model can tell right from wrong.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-060

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The copy I had had an extra newline at the end.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>The copy I had an extra newline at the end.</code> | Harper 2.13 |

### tech-070

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>I used to work on the search team, so I'm used to reading query plans.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-081

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Please accept the invitation before you try to sign in.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-082

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Who's going to review the permissions on this bucket?</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>who's going to review the permissions on this bucket?</code> | Harper 2.13 |
| Other change | <code>Who's going to review the permission on this bucket?</code> | RoBERTa INT8 |

## Clean Literal

### tech-019

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Márta named the new branch `fix/invalid-utf8`.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>Marta named the new branch `fix/invalid-utf8`.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25 |
| Other change | <code>Marta named the new branch `fix/invalid-uhf`.</code> | Harper 2.13 |

### tech-033

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The setup guide is at https://example.com/docs/setup?lang=en&amp;mode=dev.</code> | Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>The setup guide is at https://example.com/docs/setup? lang=en&amp;mode=dev.</code> | LibreOffice 26.8 |

### tech-052

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The value of `max_retries` must be greater than zero.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>The value of `retrieves` must be greater than zero.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>The value of `max_retries must be greater than zero.</code> | Google MediaPipe |

### tech-053

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The file named `run.sh` is missing from the archive.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>The file named `run.Sh` is missing from the archive.</code> | Harper 2.13 |

### tech-057

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Our linter flags “teh” even inside quoted examples.</code> | GPT-6 Luna, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>Our liner flags “the” even inside quoted examples.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>Our linter flags “the” even inside quoted examples.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Isolatte Desktop, Isolatte Review, Isolatte Research |
| Other change | <code>Our listener flags “the” even inside quoted examples.</code> | Google MediaPipe |

### tech-064

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Run `git status` before you switch branches.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>Run `git status` before you switch the branches.</code> | Kotoshu CC |

### tech-068

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Send the request ID to support@example.org if the problem persists.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-076

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Thanks for catching that typo in the changelog, José!</code> | LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>Thanks for catching that typo in the change log, Jose!</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>Thanks for catching that typo in the changelog, Josh!</code> | Harper 2.13 |
| Other change | <code>Thanks for catching that type in the changelog, José!</code> | Kotoshu CC |

### tech-094

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The placeholder `{user_name}` is replaced when the email is sent.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>The placeholder `{username}` is replaced when the email is sent.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>The placeholder {user_name} is replaced when the email is sent.</code> | Google MediaPipe |

### tech-097

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The message “No results found” appears when the filter excludes every row.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The message “No result found” appears when the filter excludes every row.</code> | Kotoshu CC |

## Clean Syntax

### tech-003

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Neither of the two buttons does anything while the upload is pending.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>Neither of the two buttons do anything while the upload is pending.</code> | Kotoshu CC |

### tech-017

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>What looks like a deadlock is actually a long network timeout.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-040

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The changes that the reviewer requested have already landed.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-043

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Had I known about the outage, I would have delayed the rollout.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>Had I known about the outage, I would have delayed the roll out.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |

### tech-066

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>All the information you need is in the first two paragraphs.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-078

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>A number of tests still fail on machines with less than 8 GB of RAM.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>A number of tests still fail on machines with less than 8 gigabytes of RAM.</code> | Harper 2.13 |

### tech-080

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The number of retries has fallen since we changed the default.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-085

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The only thing missing from the release notes is a migration guide.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-089

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Every line in these files starts with a timestamp.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-095

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Why did the job that usually takes an hour finish in seconds?</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

## Clean Terminology

### tech-006

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Oxygen XML Editor can validate a DITA map before publication.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>Oxygen XML Editor can validate a DICTA map before publication.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>Oxygen XML Editor can validate a DATA map before publication.</code> | LanguageTool 6.8, LanguageTool Dec 25 |
| Other change | <code>Oxygen XML Editor can validate a Data map before publication.</code> | Harper 2.13 |
| Other change | <code>Oxygen The XML Editor can validate a DITA map before publication.</code> | Kotoshu CC |

### tech-008

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Does ChatGPT recognize the acronym DITA without an example?</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>Does Chatting recognize the acronym DICTA without an example?</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>Does ChatGPT recognize the acronym DATA without an example?</code> | LanguageTool 6.8, LanguageTool Dec 25 |
| Other change | <code>Does ChatGPT recognize the acronym Data without an example?</code> | Harper 2.13 |
| Other change | <code>Does ChatGPT recognize the acronym DITA as an example?</code> | RoBERTa INT8 |

### tech-024

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>The OpenTelemetry collector runs in its own container.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The Open Telemetry collector runs in its own container.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25 |
| Other change | <code>The Telemetry collector runs in its own container.</code> | Harper 2.13 |
| Other change | <code>The OpenTelemetry collector runs into its own container.</code> | Kotoshu CC |

### tech-045

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Isolatte stores the last successful import in a local cache.</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>Isolate stores the last successful import in a local cache.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13 |
| Other change | <code>Isolated stores are the last successful import in a local cache.</code> | Google MediaPipe |

### tech-049

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>I used Wireshark to inspect the traffic between the two VMs.</code> | LanguageTool 6.8, LanguageTool Dec 25, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>I used Wire shark to inspect the traffic between the two V Ms.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>I used WireGuard to inspect the traffic between the two VM's.</code> | Harper 2.13 |
| Other change | <code>I've never seen a single one of those.

I used Wireshark to inspect the traffic between the two VMs.</code> | Google MediaPipe |

### tech-058

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>I added WebAuthn and gRPC to my personal dictionary.</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>I added Autobahn and grip to my personal dictionary.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>I added Wealth and gRPC to my personal dictionary.</code> | LanguageTool 6.8, LanguageTool Dec 25 |
| Other change | <code>I added Wealthy and gRPC to my personal dictionary.</code> | Harper 2.13 |
| Other change | <code>I added WebAuthentic and gRPC to my personal dictionary.</code> | Google MediaPipe |

### tech-059

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>In VS Code, press Ctrl+Shift+P to open the Command Palette.</code> | LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>In VS Code, press Carl+Shift+P to open the Command Palette.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>In VS Code, press Control+Shift+P to open the Command Palette.</code> | Harper 2.13 |

### tech-062

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>Our docs use PostgreSQL on the first mention and Postgres thereafter.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8 |
| Other change | <code>Our docs use PostgreSQL on the first mention and Postures thereafter.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>Our docs use PostgreSQL on the first mention, and PostgreSQL thereafter.</code> | Google MediaPipe |
| Other change | <code>Our docs use PostgreSQL at the first mention and Postgres thereafter.</code> | RoBERTa INT8, Kotoshu CC |

### tech-092

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>An LLM can produce fluent slop even when the prompt is clear.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>An LL can produce fluent slop even when the prompt is clear.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>An LLM can produce fluent slope even when the prompt is clear.</code> | Google MediaPipe |

### tech-096

| Outcome | Text | Engines |
|---|---|---|
| Correct as written | <code>We rebuilt the SQLite index after switching to UTF-8.</code> | LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>We rebuilt the SQLite index after switching to FUT-8.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>We rebuilt the SQLite index after switching to Uhf-8.</code> | Harper 2.13 |

## Confusion

### tech-018

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The proxy blocks all requests accept those from localhost.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Isolatte Desktop, Proofbird INT8, OGrammar INT8 |
| Exact repair | <code>The proxy blocks all requests except those from localhost.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, Kotoshu CC |
| Other change | <code>The proxy blocks all requests accept those from local host.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>The proxy blocks all requests, except those from localhost.</code> | RoBERTa INT8 |

### tech-038

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The new policy will effect how long we retain chat history.</code> | LibreOffice 26.8, Hunspell 1.7.2 |
| Exact repair | <code>The new policy will affect how long we retain chat history.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-051

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The new model uses less memory then its predecessor.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13 |
| Exact repair | <code>The new model uses less memory than its predecessor.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-056

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>That context window is to small for the entire transcript.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Kotoshu CC |
| Exact repair | <code>That context window is too small for the entire transcript.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |

### tech-073

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>We might loose unsaved changes if we restart now.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Research |
| Exact repair | <code>We might lose unsaved changes if we restart now.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Other change | <code>We might lose unsaved changes if we start now.</code> | RoBERTa INT8 |

## Mechanics

### tech-034

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>This release fixes a race condition in the the LLM worker.</code> | None |
| Exact repair | <code>This release fixes a race condition in the LLM worker.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8 |
| Other change | <code>This release fixes a race condition in the LL worker.</code> | LibreOffice 26.8, Hunspell + LT 6.8 |
| Other change | <code>This release fixes a race condition in the the LL worker.</code> | Hunspell 1.7.2 |
| Other change | <code>This release fixes race conditions for LLM workers.</code> | RoBERTa INT8 |
| Other change | <code>This release fixes a race condition on the the LLM worker.</code> | Kotoshu CC |

### tech-074

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Can we move the demo to Thursday.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>Can we move the demo to Thursday?</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8 |

### tech-091

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The installer couldn't find the user's home directory..</code> | LibreOffice 26.8, Hunspell 1.7.2, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>The installer couldn't find the user's home directory.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, GPT-6 Luna, RoBERTa INT8 |
| Other change | <code>The installer couldn't find the user's home directory...</code> | Harper 2.13, Google MediaPipe |

### tech-093

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The client retries the request if if the connection drops.</code> | LibreOffice 26.8, Hunspell 1.7.2, Kotoshu CC |
| Exact repair | <code>The client retries the request if the connection drops.</code> | Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The client retries the request if is the connection drops.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25 |

### tech-099

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The editor doesnt send your text to our servers.</code> | Isolatte Research, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>The editor doesn't send your text to our servers.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, Isolatte Desktop, Isolatte Review, Proofbird INT8 |
| Other change | <code>The editor doesn’t send your text to our servers.</code> | GPT-6 Luna |
| Other change | <code>The editorn't send your text to our servers.</code> | RoBERTa INT8 |

## Number

### tech-004

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Both checkbox must be selected to enable the export.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Isolatte Research |
| Exact repair | <code>Both checkboxes must be selected to enable the export.</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Proofbird INT8 |
| Other change | <code>Both checkboxes must be selected to enable export.</code> | Google MediaPipe |
| Other change | <code>Both checkboxs must be selected to enable the export.</code> | RoBERTa INT8, OGrammar INT8 |
| Other change | <code>Both the checkbox must be selected to enable the export.</code> | Kotoshu CC |

### tech-031

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>One of the sample prompt contains a typo.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>One of the sample prompts contains a typo.</code> | Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research |
| Other change | <code>One of the sample prompts contained a typo.</code> | RoBERTa INT8 |

### tech-054

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Several users reported the same problem on three different device.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>Several users reported the same problem on three different devices.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8 |

### tech-055

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The trial lasts for seven day after activation.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Kotoshu CC |
| Exact repair | <code>The trial lasts for seven days after activation.</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The trial lasts seven days after activation.</code> | Google MediaPipe |

### tech-098

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The new endpoint accepts up to 100 request per minute.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Kotoshu CC |
| Exact repair | <code>The new endpoint accepts up to 100 requests per minute.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |

## Possessive

### tech-021

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The maintainers moved there examples to a separate repository.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25 |
| Exact repair | <code>The maintainers moved their examples to a separate repository.</code> | Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |

### tech-048

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Could you check who's SSH key is still active?</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, Isolatte Research, RoBERTa INT8, Kotoshu CC |
| Exact repair | <code>Could you check whose SSH key is still active?</code> | GPT-6 Luna, Isolatte Desktop, Isolatte Review, Proofbird INT8, OGrammar INT8 |

### tech-072

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The logs include each users email address.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>The logs include each user's email address.</code> | Google MediaPipe, GPT-6 Luna, RoBERTa INT8 |
| Other change | <code>The logs include all users email address.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25 |

### tech-077

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>You can change you're password from the account menu.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Kotoshu CC |
| Exact repair | <code>You can change your password from the account menu.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |

### tech-083

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>It's safe to delete the cache once the worker has finished it's job.</code> | LibreOffice 26.8, Hunspell 1.7.2, Kotoshu CC |
| Exact repair | <code>It's safe to delete the cache once the worker has finished its job.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, GPT-6 Luna, Isolatte Desktop, Isolatte Review, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>It's safe to delete the cache once the worker has finished their job.</code> | Google MediaPipe |
| Other change | <code>It's safe to delete the cache once the worker has finished its's job.</code> | Isolatte Research |

## Preposition

### tech-012

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Please reply my message in the release channel.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Isolatte Desktop, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>Please reply to my message in the release channel.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research |
| Other change | <code>Please reply to my message on the release channel.</code> | RoBERTa INT8 |

### tech-013

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The API client is compatible to Python 3.12.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Isolatte Desktop, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>The API client is compatible with Python 3.12.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8 |

### tech-014

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>I'm looking forward to test the new extension.</code> | LibreOffice 26.8, Hunspell 1.7.2, Proofbird INT8, Kotoshu CC |
| Exact repair | <code>I'm looking forward to testing the new extension.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, OGrammar INT8 |

### tech-016

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>We rely regular backups to recover deleted projects.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>We rely on regular backups to recover deleted projects.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, RoBERTa INT8 |

### tech-037

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The preview depends of the fonts installed on your machine.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, OGrammar INT8 |
| Exact repair | <code>The preview depends on the fonts installed on your machine.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8 |
| Other change | <code>The preview depends from the fonts installed on your machine.</code> | Kotoshu CC |

## Spelling

### tech-007

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The default timeout is configurabel in the desktop app.</code> | RoBERTa INT8, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>The default timeout is configurable in the desktop app.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research |

### tech-044

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Please include the exact error mesage when you open an issue.</code> | Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>Please include the exact error message when you open an issue.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna |
| Other change | <code>Please include the exact error me sage when you open an issue.</code> | Harper 2.13 |
| Other change | <code>Please include the exact error messages when you open an issue.</code> | RoBERTa INT8 |

### tech-075

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>ChatGPT generated a plausible but inacurate summary of the patch.</code> | RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Exact repair | <code>ChatGPT generated a plausible but inaccurate summary of the patch.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research |
| Other change | <code>Chatting generated a plausible but inaccurate summary of the patch.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>ChatGPT The generated a plausible but inacurate summary of the patch.</code> | Kotoshu CC |

### tech-079

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>I couldn't reproduce the crash in a clean enviroment.</code> | Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>I couldn't reproduce the crash in a clean environment.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8 |

### tech-087

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>You can download the lastest build from https://example.org/releases.</code> | Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>You can download the latest build from https://example.org/releases.</code> | Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8 |
| Other change | <code>You can download the saltest build from https://example.org/releases.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |
| Other change | <code>You can download the fastest build from https://example.org/releases.</code> | LanguageTool 6.8, LanguageTool Dec 25 |

## Verb Form

### tech-020

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Avoid to store access tokens in plain text.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Isolatte Desktop, Proofbird INT8, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>Avoid storing access tokens in plain text.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8 |
| Other change | <code>Avoid to store access tokens in plaintext.</code> | Harper 2.13 |

### tech-026

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>This setting lets administrators to hide inactive accounts.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, OGrammar INT8 |
| Exact repair | <code>This setting lets administrators hide inactive accounts.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, RoBERTa INT8 |
| Other change | <code>This setting lets administrators to hide in accounts.</code> | Kotoshu CC |

### tech-046

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The parser should rejects empty attribute names.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Kotoshu CC |
| Exact repair | <code>The parser should reject empty attribute names.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |

### tech-067

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The plugin stopped respond after I switched workspaces.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Kotoshu CC |
| Exact repair | <code>The plugin stopped responding after I switched workspaces.</code> | Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>The plugin stopped respond after I switched workspace.</code> | LibreOffice 26.8, Hunspell 1.7.2, Hunspell + LT 6.8 |

### tech-100

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Would you mind to review my changes before lunch?</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Proofbird INT8, Kotoshu CC |
| Exact repair | <code>Would you mind reviewing my changes before lunch?</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, RoBERTa INT8 |
| Other change | <code>Would you mind review my changes before lunch?</code> | Isolatte Review, Isolatte Research |
| Other change | <code>Would you mind to reviewing my changes before lunch?</code> | OGrammar INT8 |

## Verb Tense

### tech-005

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The driver was wrote for an older version of Windows.</code> | LibreOffice 26.8, Hunspell 1.7.2, Isolatte Desktop, Proofbird INT8, Kotoshu CC |
| Exact repair | <code>The driver was written for an older version of Windows.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Review, Isolatte Research, RoBERTa INT8, OGrammar INT8 |

### tech-029

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>The credentials have already been revoke.</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Kotoshu CC |
| Exact repair | <code>The credentials have already been revoked.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, Isolatte Research, RoBERTa INT8, OGrammar INT8 |
| Other change | <code>The credentials have already been revoking.</code> | Isolatte Desktop, Isolatte Review, Proofbird INT8 |

### tech-035

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>Did the new model forgot the first instruction?</code> | LibreOffice 26.8, Hunspell 1.7.2, Harper 2.13, Isolatte Desktop, Isolatte Review, Isolatte Research, Proofbird INT8, Kotoshu CC |
| Exact repair | <code>Did the new model forget the first instruction?</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Google MediaPipe, GPT-6 Luna, RoBERTa INT8, OGrammar INT8 |

### tech-065

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>I have ran the importer twice with the same input.</code> | LibreOffice 26.8, Hunspell 1.7.2, OGrammar INT8, Kotoshu CC |
| Exact repair | <code>I have run the importer twice with the same input.</code> | Hunspell + LT 6.8, LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, Isolatte Research, RoBERTa INT8, Proofbird INT8 |

### tech-090

| Outcome | Text | Engines |
|---|---|---|
| Unchanged | <code>We didn't received a webhook when the subscription expired.</code> | Isolatte Research, Kotoshu CC |
| Exact repair | <code>We didn't receive a webhook when the subscription expired.</code> | LanguageTool 6.8, LanguageTool Dec 25, Harper 2.13, Google MediaPipe, GPT-6 Luna, Isolatte Desktop, Isolatte Review, RoBERTa INT8, Proofbird INT8, OGrammar INT8 |
| Other change | <code>We didn't received a web hook when the subscription expired.</code> | LibreOffice 26.8, Hunspell 1.7.2 |
| Other change | <code>We didn't receive a web hook when the subscription expired.</code> | Hunspell + LT 6.8 |
