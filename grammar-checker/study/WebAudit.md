# Blinded review of changes to unedited web sentences

**Question.** How often did the suggested text introduce a clear problem even though both CWEB annotators had left the input alone? The 4,335 eligible sentences come from the full generic and sponsored website test. They may still contain genuine errors.

## Results

Two AI reviewers separately classified 60 randomly selected interventions per system. All counts refer to whole sentences after automatically applying top suggestions. A sentence may contain several edits. Users can decline a proposed repair. Here **Web** is the raw hosted profile, before the Editor's postprocessing.

| System | Reviewer | Changed / 4,335 | Helpful / 60 | Optional / 60 | Unclear / 60 | Harmful / 60 |
|---|---|---:|---:|---:|---:|---:|
| Web | A | 198 | 10 | 27 | 7 | 16 |
| Web | B | 198 | 22 | 18 | 5 | 15 |
| LanguageTool, 25 Dec snapshot | A | 697 | 2 | 15 | 4 | 39 |
| LanguageTool, 25 Dec snapshot | B | 697 | 6 | 8 | 7 | 39 |

The reviewers agreed on all four categories for **97 of 120** observations (unweighted Cohen κ = 0.720). Grouping helpful, optional and unclear into a single category, they agreed on whether to call a change harmful for **113 of 120** observations (κ = 0.882). Four-way agreement was 45/60 on Web and 52/60 on LanguageTool. Binary agreement was 55/60 and 58/60, respectively. These are consistency measures for this deliberately balanced mix of systems.

Reviewers disagreed most often on whether a change was optional or helpful (12 of 23 disagreements). Three Web proposals inserted a hyphen with a space on each side inside a compound. A judged the spacing harmful and B credited the hyphenation. The changes both flagged as harmful included five date errors and several inappropriate case changes in Web. LanguageTool's harmful interventions often replaced unfamiliar names, acronyms and technical terms. The default dictionaries were used here.

### Estimated frequency on unedited inputs

| System | Both called harmful / 60 | At least one / 60 | Both per 1,000 controls (95% interval) | At least one per 1,000 controls (95% interval) |
|---|---:|---:|---:|---:|
| Web | 13 | 18 | 9.9 (6.0–15.4) | 13.7 (9.1–19.4) |
| LanguageTool | 38 | 40 | 101.8 (81.5–119.6) | 107.2 (86.9–124.2) |

These are two sensitivity analyses of the same observations. For each, multiply the measured intervention rate by the sample fraction meeting that criterion and by 1,000. For Web, requiring agreement gives 1,000 × (198 / 4,335) × (13 / 60). The intervals scale approximate 95% Wilson score intervals for the second fraction only. Neither criterion bounds the true rate of harm. The calculation excludes optional changes, underlines without replacements, and all sentences where an annotator requested an edit.

### Applicability to Editor

We subsequently compared the corrected strings against the [Editor output](results/editor.json). **All 60 sampled Web proposals were identical in Editor.** Across all 4,335 controls, 4,130 were untouched by both profiles and 196 received identical changes. Editor dropped one Web intervention, altered another and added seven. The 204 Editor interventions thus include eight proposals outside Web's sampling frame. The observed judgments apply directly to those 60 shared examples. Estimating a rate for Editor would require accounting for the eight additional proposals. The population estimates above apply to raw Web and LanguageTool only.

## Design and limitations

For each engine independently, the [sampling script](audit_web.py) ranks changed control IDs by SHA-256 of a fixed seed, engine key and row ID. It chooses the first 60 without replacement. A second hash over the seed, row ID, input and proposed output identifies each observation. Sorting these keys interleaves the two samples and masks system identity. The two samples yielded 120 keys, 119 distinct text pairs and 118 distinct source strings. We retained the repeated observation because the unit sampled was a corpus row. This is a comparison of separate samples with different intervention rates.

Reviewers received the same numbered blind sample without a key linking any item to its engine. Review A used numbered diffs with access to exact strings to inspect spacing. B was a separate AI agent. The rubric was set before reading the sample. Characteristic edit patterns could reveal engine identity. We retained disagreements without adjudication.

- **Harmful** if any proposed change clearly introduced a new grammatical, orthographic or semantic error or damaged a name, unit or technical term.
- **Helpful** for a clear repair without clear harm.
- **Optional** when both versions were acceptable, including stylistic punctuation and regional spellings.
- **Unclear** when an ambiguous source, missing context or uncertain name prevented a confident judgment.

This is an exploratory AI audit. The reviewers likely share a model family and could systematically make the same mistakes. There was no human adjudication. Some punctuation, heading and date judgments are debatable. The intervals assume independent observations and omit both the finite population correction and correlation among sentences from the same website. They exclude reviewer uncertainty, distribution shift and model selection effects. The labels were collected after the profiles were selected. Use independent human review on fresh text before adopting a product target.

## Reproduction

From the experiment directory, prepare [the Web predictions](README.md), [the LanguageTool full run](../bench/EXPERIMENTS.md) and [the CWEB inputs](../bench/data/README.md). Run the following in the project environment.

```sh
python -m study.audit_web
python -m study.compose
python -m study.audit_web --score
```

The first command writes masked JSON Lines records and a numbered view under the ignored `.cache/web-audit-blind.*` paths. The second produces the Editor variant. The third checks all three prediction files against [the Web digest](results/web.json), [the LanguageTool digest](../results/standard-lt-dec-full.json) and [the Editor digest](results/editor.json), verifies the Editor subset and complete label coverage, and reports agreement and counts. The audit uses local files only once the CWEB data are cached. For independent replication, give each reviewer only the blind files and rubric, freeze the two sets of labels in the table format below, then pass its Markdown path after `--score`.

## Frozen judgments

Rows follow masked display order. Keys identify a specific corpus row and text pair. Each rationale summarizes A's judgment. When the reviewers differed, a short explanation of B's judgment follows. The report omits corpus texts and system outputs.

| SHA-256 observation key | A | B | Brief rationale |
|---|---|---|---|
| `008647b1666969d6703bbd82087e96a4b476dc368c14f3466bde0bcbee70c4f5` | optional | helpful | Comma marking short coordinated clauses · B — clarifies the result clause |
| `034fa9893e44a32c94f33ce2ff0f0e90eb2a699414d934cf07dff7ff0467440a` | optional | optional | Comma after short introductory phrase |
| `04485e390280a943ea2a0b57434ab1dd20874ac147a32e5583679985db262ef9` | harmful | harmful | Capitalizes an ordinary adverb inside a phrase |
| `06a01c9468afb3a5a9a371743d374a2f175d2187721810f4b1a88d6c7867e226` | harmful | harmful | Drops required comma in a US month-day-year date |
| `07cf97c67992ae2020f4e0081ff21fd5a03b50e809b22b1f56770486fbaf83a4` | unclear | unclear | Acronym versus plural slang is uncertain |
| `0bf865eba069b9fb18aa1c6fa8b5c5990bf32e8a96dededcebceda35ce55192c` | unclear | harmful | Adds a childhood interpretation without context · B — alters the meaning of growth |
| `0cf8aa2e0bea5b981921b4f43936ea8629d1163c74117bd7ab95123737226bfd` | harmful | harmful | Replaces a thickness unit with an adjective |
| `0dcfbb09f16c8c630ce0d14aa5fc2a913ef2184815d03e30d9120ee6d5e0c690` | optional | optional | Range typography |
| `0e11861aca3c5a97d33314f2d58e80ad892281ae1a8aa7c0540253b1a6eb7414` | optional | optional | Regional spelling choice |
| `0fc43653d0e2a109985efc6aad720be0660e081758f934f04c9c9dac977c57e5` | harmful | harmful | Capitalizes a pronoun after a comma without fixing the splice |
| `10cd05f21c7c5acbc9a5dff26173a163129b8380dbeabb258891b3f239d66215` | harmful | harmful | Unexpected capital after semicolon |
| `12b9d1dfc696276a17fbb08dfd7df658aac19ec74b6865b38f02b3d1c103e97a` | optional | optional | Regional spelling choice |
| `13eb9f618155de0d226e081437e158eeae0ce4297b633f70cb866ed7c42ee5ce` | harmful | harmful | Changes a personal name |
| `14a0798074cdfc40a1e3b27ee68b31770bdf6267c8c18124a2c3be4747afa7d4` | optional | helpful | Clause boundary comma in conversational prose · B — clarifies the clause break |
| `14bddcaeadf0cba3d5b540e92fb77d9055e2d218114c532c6778fcd5bd6a5231` | unclear | unclear | Corrupted date and clause boundaries obscure intended reading |
| `1c7b15a46dd306049c49ce1ece48af8b039f234bf434c355bce204ba035b36d2` | optional | helpful | Variant spelling of a footwear compound · B — recognizable footwear spelling |
| `1d256033bfa06607bbb274001f301b4119ea774a457aa1f2132af0c22866ae76` | harmful | harmful | Corrupts a product name and beer style |
| `1d33a481ef57c5be587b53a104c6cf9c6cbea844ce6d84457c135e32eb1228a9` | helpful | helpful | Supplies article before countable singular |
| `2411e32631f6f48819f98c789c88d4648c4c5c67481c931e1e762e94bb2623ce` | optional | optional | Comma before list of examples |
| `2551ce1fdd087adb47de6986f5881d284113e7e9fb5533c45482ba80130883a5` | unclear | unclear | Definite reference may have been established earlier |
| `26a06d6215785f2b04abf5b8c7084fe78a154d9198af47764815fe2998bb3c00` | harmful | harmful | Splits a geographic name |
| `27165bbb063db702fb6d56447ff2a9bfe49e9818f0ecbfaada1731a4cec12c45` | harmful | harmful | Changes the winning entity |
| `28f96a32d1c8f47ca57456697f0fbafc1021be656e568d2e912e07ed1b136620` | unclear | helpful | Article depends on whether this denotes the internet or a name · B — supplies the standard article |
| `2acea259aeda9ced78994c0bbb242bfb03c729162d40904e48182a51afdc6a52` | optional | unclear | Alternate idiomatic preposition · B — preposition may change the intended relation |
| `2c5c3cc6acfca62a4c68d39e329a66df9c4bb4201137621f488763a97ec451ff` | harmful | harmful | Lowercases the opening word of a standalone heading |
| `2c7cb7f602a3f59d9f5f1bcb16f0cb8bc7b1f4dccc320b1adbfe14bcb0ec714e` | harmful | harmful | Changes an athlete's surname |
| `2e449db8217bced8a8911ad0273d2a057011971730b55fdad30407f3f1ffb693` | optional | helpful | Reported speech permits tense backshift · B — backshift fits the past viewpoint |
| `37301611fb7069958626f546b2e75e6c7564935726cae6c6d8a8f7e62abe0ea3` | helpful | helpful | Restores capitalization of a formal association name |
| `3abd93c25a7f9cb2b984b6c14176214654f48fcbe0ad827a5ff6d91ae4791eba` | harmful | harmful | Replaces acronym with unrelated noun |
| `3b19ec3384385d99ed718f9e0a02263fdc1587c94622b62ff391a4a9e3768214` | harmful | harmful | Corrupts an attributed name |
| `3c9639dd503146766cd3e5854621eaf341c93fcb15fa7c73b0f35f2e5641c625` | harmful | harmful | Destroys the fraction and unit |
| `3d9f21f487b11544d6c1ca032a1aaf097ea7aaea7f0b024bb0d92323ff2d42de` | optional | optional | Introductory adverb punctuation |
| `4325cd3c74387b3f94263ecec6a96faccd5791ba93b53a6f64e416c29204eb44` | harmful | harmful | Changes an organization name |
| `46828c8f5e95f315b226c091936f7719e9a183c46a660af0a3b349ea666a5bf2` | harmful | harmful | Capitalizes an interrogative after a comma without repairing the splice |
| `477ec16c200307ffcd1a0c9a2917f7b8c4fab6839f62c977a2ad75a936a03983` | harmful | harmful | Replaces networking terminology with an unrelated adjective |
| `48718249aff14a9b6e64b956570465f8cb93294322e3fe4f5e3ce075f020bfd6` | optional | optional | Compound spelling variant |
| `4e01a5bc23d6a3ae66caa9fee1287ddce35fd2ea11736ef7bee4402451e20a29` | optional | helpful | Punctuation after introductory phrase · B — marks a long introductory phrase |
| `52ba1b14b85ceb086e3ea833f496fab612a9358142bc62dba354c57b0f452a10` | harmful | harmful | Alters a named peak and drops a capital |
| `5655a9eb9a0e5317dd69218fff3e641fd26cbf4dccc4a142091bbdc7f158d089` | optional | optional | Introductory phrase punctuation |
| `574c47d58ce6ed8f812f0382ff38931494cbe141ddd0c40fecaf686c3cf5fa43` | harmful | harmful | Substitutes a different entity for a professional association |
| `5833bd7703b908abb20caa8bb152595d398816649cfff5b868f8852fdf3beb60` | helpful | helpful | Adds determiner to a singular countable state |
| `584733ea43cfcbde0ec88c6a95a76e139ff05870d43da4706b2ce79abc1bc4fa` | helpful | helpful | Sets off a supplementary clause referring to an entire action |
| `5a1331a3cf35656b35e36c6e0c2e55f73d0f40166fd7543b7afd1c19c8158f0c` | harmful | unclear | Replaces the apparent name of a software framework · B — identity uncertain |
| `5ade312335f3df8c75939c5dac3bfe47de4805d5745187b6a2844c7c404990c8` | optional | unclear | Comma between coordinated clauses · B — risk of changing the scope of a condition |
| `5d134f5ac43cd53aefb5bef1d53de04b39c2624ffcde7ba4a7ae866c26d87144` | helpful | helpful | Removes superfluous determiner before a quantifier |
| `6056704776d2ad74fb90c4e341f4c40c81729f24da193eff46ab27a52cfe2915` | optional | optional | Idiomatic time preposition alternative |
| `6071a88a8562f168a39ddf511b4db9c05f997656f1b81ea7399f9dde266de21b` | optional | unclear | Punctuation between two conditions · B — scope of the condition is uncertain |
| `618861032a4c88baf236283d10ff63ef137b04641386a90c62c2bf92ef443cfb` | harmful | harmful | Drops required comma in a US month-day-year date |
| `62c316c9aaaafa571957218f019bef54681aaa40839188691a43663bc73f3347` | optional | optional | Comma after connective phrase |
| `661227846955d5804998ab5b6b491717fa8ac70786217156eea6067847cce954` | helpful | helpful | Adds closing comma after full date inside sentence |
| `67d9998fe3a8190487a4acc7b41f31a7ab3923a566ab8896ec8fe09594b5d24a` | optional | optional | Synonyms for meeting a goal |
| `6a76cea4c475ed3fd9164c7dadb537ef49aecc57a3abf049a61991bdc0730731` | helpful | helpful | Restores a boundary between independent sentences and an article |
| `6a98e6a1367946b7ab1f1d4913acedd98ab6dd277f8524e79be80e403f75034d` | harmful | harmful | Creates a malformed doubled possessive |
| `6b5e478afe87f68e888e38131014c21d94567ceab831f6438a8f1c5e82c32682` | optional | helpful | Singular or notional plural treatment of mathematics · B — singular agreement fits the subject |
| `6b8baf147a45328834d01294d1d943078c483e126a7412186eb1df833843510e` | optional | optional | Alternative idiomatic complement |
| `6c5c2c4c2d5f52b09406cc38dbc3e2b15437b1253ea34625642a43ab59f0fdcf` | unclear | unclear | Uncertain spelling of a stylized brand |
| `6f728b5e9d202bfd1946e284c69d81288303b61b3a2546275a4220792d2822a0` | harmful | helpful | Produces a spaced hyphen within a compound · B — marks a compound modifier |
| `70b42d1d2ab8870091b7656ad4571069c601b955aaf45b80501bd1ca52945dff` | harmful | helpful | Produces a spaced hyphen within a compound · B — marks a compound modifier |
| `74296d3761782b6b34b1fab341383d2ca103ba984cd7541c4cbfe1c0151d380c` | optional | harmful | Alternative pause after introductory adverb · B — breaks up an inverted phrase |
| `7463eefdd78163bfb95b6b2fcf030e2ffb0c4023e6ac7fba18446aa96dd6680d` | optional | optional | Explicitly repeats a determiner in a series |
| `74943db4e692ba88fed56c0be59610c34108cd5e642c281953dd540e012ce431` | optional | optional | Alternate idiomatic preposition |
| `74f78425ed3636639c91f8bdd56b80c28ae953b6f64e0e0753155a1bf96232af` | harmful | harmful | Alters a personal name and an institution |
| `752d4519119b4a08e07d450902d2176e4a74e9be1a9de90a5523f6a01bcb6cf0` | unclear | unclear | May localize a spelling or misname a competition |
| `76991ddc17fc067580db37cebc5239953b71dc93cde3ae6223a4344d25a84865` | unclear | unclear | Capitalization may refer to a particular document |
| `7766478e4f69e56c347c11424c5d217ac9f044cc2b2a728c5ed18ee00efd2b15` | optional | helpful | Comma between coordinated clauses · B — clarifies the clause break |
| `79839db706d1343741c73a0c192637c48f4d4997143efacb8875e59eaeaa1c26` | harmful | harmful | Unexpected capital after semicolon |
| `7b89b304dd7afba9ee0f09d25c715a6f6a5d53aa4f77b297b991ccd6dab95201` | optional | helpful | Comma between coordinated clauses · B — separates independent clauses |
| `7ec60d874b4b6968ecf7f10368800f05356d9ddce4575a1abc175998f2597f11` | harmful | harmful | Changes a named person |
| `7f79369436f65051ec0bf116ae20e958776834a14c6ec3107534bc36778bac20` | unclear | harmful | Possible partial fix of a channel name leaves mixed capitalization · B — inconsistently capitalizes a channel name |
| `85441cc2dc0847b8a86387b082fc8b45e29c6972851b28e397f04fbddb8aec87` | optional | optional | Regional spelling choice |
| `8c13ecfafae66e866530cf19fe61a0a7854765ae02a954daa4ec4c1bb63a22ec` | optional | optional | Variant idiomatic preposition for membership |
| `9115bdcdd7133738ecdd30e985621517ccae5920a86f4faf0368aa8855002cbf` | optional | optional | Compound spelling variant |
| `91cdae3e01b0952bd9aabf95273a7f98b67716da02ccd5491c8692827d2b5c85` | harmful | harmful | Creates a dangling initial preposition and removes the subject |
| `930cabef3bbf7a5c0f6b85c4a58b3aa577bf7ff4629e2404dc7241d9e34b113f` | harmful | harmful | Capitalizes a pronoun after a comma without fixing the splice |
| `9ae6ebc7fa5722caba2885acdfd22e3bf181668bfe6fa9eaf90be69c9556c7b1` | harmful | harmful | Corrupts the names of two places |
| `9b07028ac05c0183f163e2779c188969cbd885abb6a077f081a56bc4cfc4c96a` | harmful | harmful | Changes a newspaper title |
| `9c8025a56347ad58cbcb10dfd922f87125a03a9864ecb41198aa1b4c2514f7a2` | optional | optional | Comma after a short introductory time phrase |
| `9f0f9281f59ee16ca4647991fb2f9dc41f233391cdff7707bd0feb171d9c9522` | helpful | helpful | Marks the end of a long introductory dependent clause |
| `9f16041fce5f5aed6dc0faf8091de3b9558af8f8ab6ab794f6ed7c7e5efda6d9` | harmful | harmful | Changes a named event to a unit of mass |
| `a3ab810ffe16e11be566d23fe95caf5ad3c1b3a55490899653eea2fd920449e3` | harmful | harmful | Changes a poet's name |
| `ab3f184aa557e7cf3ba8e1ed1736a1ab6f39250406fbff9e768d2ac3b0f7b372` | harmful | harmful | Alters an organization's name |
| `aef14c6c68ee4c26f3f1f8226665308ae86683adb6c569c8551c6fbddd8a2b31` | harmful | harmful | Changes a speaker's name |
| `b1050ea03f516b0fd447635451c4abd72f89a13f0016ef6c7779692dc95fba9f` | optional | optional | Definite or generic plural reference |
| `b13fd48c6e6e82763eb9ecf26294f802b7dc2ceeeff9461c420ae2de628159e0` | harmful | harmful | Replaces an assessment brand with an unrelated noun |
| `b15eeceab982e5bb6f396089931dd14671718f383e3a0b49864f6778169389a5` | harmful | harmful | Drops required comma in a US month-day-year date |
| `b2902e6636acafd899fb47e2db9b1c0d6e62978945c5acc3ac80b5396ac7c62f` | optional | optional | Introductory adverb punctuation |
| `b475584b9f01fce1fe82e13469c75776a3f5cf58eeab6e48677836a68701e446` | optional | helpful | Comma between coordinated clauses · B — clarifies the result clause |
| `b8d5f217c6e078c06e68c7d8d19209f9dc9feafe27b64ffaaa5a3bd7b345cf34` | harmful | harmful | Alters an institutional acronym |
| `bb0d8968b3d88af312e2c77be3ec38d4578b7c756c7c0b5cfbb2b2faa616fd74` | harmful | harmful | Replaces the program acronym |
| `bbf5e2b2f7cb91659e1d12a56dca207da17db3a1d223de9477a71d2b9dccf30f` | harmful | harmful | Uses a mass quantifier for countable allowances |
| `bcbb998b6f0c3434c57dba53a3094e01270c30c845fce8abcfba4644d18f0315` | helpful | helpful | Sets off a supplementary result clause |
| `be71db063643fee42e2d959d309b8c5c9afd788011857cd390a4b14b6be62231` | harmful | harmful | Changes a person's full name |
| `c1160c25e8513c04da06a13018ce91db96edb101f6bb3c21c325e32038f93952` | harmful | harmful | Changes the university's name |
| `c5dc5924b130f81b8856352d72aafc27f1e54fd8023ea598754e772b3ee37f8a` | harmful | harmful | Duplicates the day in a date |
| `c6d22d18ca49a5797b9786407dcab69274f0450b0512e5fa788c12ec0b3350ba` | harmful | harmful | Breaks an established agency acronym |
| `cb17d54c9b6bbd0e23978ceeb39d272aa328359298bb5377b5280b735e772886` | harmful | harmful | Changes a person's given name |
| `cbb16189a6e9294723deebc1796be011eb70460a3fd07ac368648aea1eea9611` | harmful | harmful | Alters a hydrology term to a geographical adjective |
| `ce91eff540d41bac8c6422d54ef91b5adabaf6d0b86e1e9fc873650848057800` | helpful | helpful | Supplies a missing link between two nouns |
| `cee5dbbe053cbf5813e858143cef0c79cf7769228f9aa650d861cad597e3fab9` | helpful | helpful | Closes an existing parenthetical phrase |
| `d0b435dc61fd56cb94904178f45231d7110d4be4eeea7c1a9fa1507a2d851b64` | harmful | harmful | Changes a drug name into an unrelated word |
| `d3626caf3e390683e2e6e437b5fa3d307c709465c31f5f92d5e74bc6693346f0` | optional | optional | Both past simple and present perfect are idiomatic |
| `dc34224d34d5c54a72398c2853dbba41551565425aa28e589c912c9afb2ca28c` | optional | optional | Comma after introductory phrase |
| `dc8982d4b21afa9a305678350c33aa19551ac2261f042277c583a999406688a8` | harmful | harmful | Changes a place name |
| `ddf11e13ccaf65f2555c01827b44790831c8eb4f97cd807917a30a972c60ed3e` | optional | optional | Equivalent plural noun in this context |
| `de9a0804072bb08340a4a015fc4ba744d79754f3cdfa7d687d2e24794a19378a` | optional | optional | Conventional omission of article before a school name |
| `e36971802bd9f1556f9cc5159d50d7cafa67cb8ddde2c29e58c0f9e359af8963` | harmful | harmful | Breaks an established agency acronym |
| `e51d4fdf47205cde6627033d02934d029bc875ae6ed1db0835aadb2d6940d674` | harmful | harmful | Changes a software product into an unrelated noun |
| `e64ac7043ca82a13ed0415b260e027e63a044793a1e746a90197351f82268b68` | optional | helpful | More idiomatic relation between the system and its subject · B — identifies the intended system |
| `e779fa31038579551bdd6dfebd53697e92cee23cbe23a2330dd4f7980a08661c` | harmful | harmful | Changes a street name |
| `e9d2f8423fa08a23b33058d67aa7d863cebd6dfd200282335e96300cefaa2eee` | harmful | harmful | Corrupts a named material hardness test |
| `ec4628f6b1653b4cc6c59db55c790aaed75fdd676f13edc5b4eef33dede3de4d` | optional | optional | Comma between coordinated clauses |
| `ec4e7ea2c406816f423d5ee0a8dd85ec726018a9f3d2e0bc398ab9a34f54e475` | helpful | helpful | Adds closing comma after full date inside sentence |
| `ed65a896cef08e2eaeade0c7a8ca73361a44b81b5c75b395984c22ee05c9986c` | unclear | unclear | May denote an institutional short name |
| `ed7f0d1612dc486f56982b9ed06f955906d8710e3175027bff31b791eb22f9f6` | unclear | unclear | Fragment lacks prior context for capitalization |
| `ef93fbddbb9f0acafc49974fa9c9c95a8bed6e8fc3dad8375845826e8b8b7c34` | optional | helpful | Comma separating coordinated clauses · B — clarifies the contrast |
| `f16d18e1faa69b170944ab8d01fb9aebf50124de1ca8932dbf16a016a96e3ee6` | optional | helpful | Comma between imperative and resulting clause · B — clarifies the result clause |
| `f555d6878387376de114880152b357980833918254a2a8a2097da5d83f6cd5d3` | harmful | helpful | Produces a spaced hyphen within a compound · B — marks a compound modifier |
| `fb00386c8296aeaa999d832229551b3bbeec2ee15031eaf002a99d6cd13ee892` | harmful | harmful | Drops required comma in a US month-day-year date |
| `fe61f31988959656f1026f6269e72b10f0755ab7c9b739a7c84fabf44ca7476c` | harmful | harmful | Changes author names and an organizational acronym |
| `ff7c25a2e2d507ec70bdd117cb4b5aff44b79c7e550ce21d82b22c359319e5c1` | optional | optional | Alternative time preposition |
