# DITA-OT: what Ant costs, and what a specialized implementation would save

DITA-OT 4.4.2, HTML5, Oxygen XML Editor user guide (`UserManual.ditamap`, `editor-sa.ditaval`, commit `fbb948f`):
3,384 output files, 2,028 of them HTML. Java 21, 4 cores, 8 GB heap.

**Replacing Ant saves about 2 s of 52 s, within run-to-run noise.** The HTML5 build never crosses a process boundary
after the JVM starts. What it crosses repeatedly is the file system: every step re-parses and re-serializes the topics.
Fixing that, plus one slow lookup, plus the existing parallel mode, gives **52 s → 28 s (1.85x), with Ant still in place**.

## Results

Median [min-max] of 3 interleaved rounds. Each row adds to the unpatched release unless it says otherwise.

| Configuration | Wall, s | CPU, s | Speedup |
|---|---|---|---|
| Ant, unpatched | 51.8 [51.1-53.7] | 92 | 1.00x |
| No Ant (`DirectHtml5`), same modules | 50.0 [47.7-50.5] | 89 | 1.03x |
| Ant + ParallelGC instead of G1 | 48.1 [45.8-49.6] | 82 | 1.08x |
| Ant + indexed `Job.getFileInfo` | 46.5 [45.5-50.2] | 85 | 1.11x |
| Ant + index + repaired in-memory store | 35.6 [35.3-37.2] | 76 | 1.45x |
| Ant + index + memory + `parallel=true` + ParallelGC | 28.0 [25.4-30.1] | 87 | 1.85x |
| No Ant + all of the above | 28.9 [27.9-30.3] | 91 | 1.79x |

With three runs, differences of 2-3 s are not resolved. In particular the two last rows are a tie.

Output was compared file by file (`compare.py`, `results-compare.txt`). Rows 1-4 are byte-identical. The in-memory and
parallel rows differ in 47 HTML files, only in ids made by XSLT `generate-id()`, which depend on document load order.

Median seconds per step (steps of 1 s or more):

| Step | Ant | No Ant | Ant + index | + memory | + parallel, PGC |
|---|---|---|---|---|---|
| html5 topics (XSLT) | 13.3 | 13.1 | 13.0 | 12.2 | 8.9 |
| topic-reader | 9.7 | 8.5 | 4.7 | 4.5 | 3.8 |
| move-meta-entries | 4.7 | 4.7 | 4.8 | 3.6 | 3.4 |
| conref (XSLT) | 4.5 | 4.7 | 4.6 | 3.8 | 2.2 |
| topicpull (XSLT) | 3.9 | 3.7 | 3.8 | 2.2 | 1.1 |
| clean-preprocess | 2.6 | 2.3 | 2.4 | 1.3 | 1.4 |
| keyref | 2.2 | 2.1 | 2.1 | 1.1 | 0.9 |
| maplink | 2.1 | 2.3 | 2.1 | 1.3 | 1.2 |
| topic-fragment etc. (SAX) | 1.9 | 1.9 | 2.0 | 0.6 | 0.5 |
| image-metadata | 1.8 | 1.7 | 1.8 | 0.8 | 0.3 |
| mapref | 1.2 | 1.1 | 1.3 | 1.1 | 0.9 |
| all non-pipeline Ant tasks, file copies included | 0.8 | - | 0.8 | 0.6 | 0.5 |
| JVM start + build-file parsing | 0.4 | 0.4 | 0.4 | 0.4 | 0.4 |

### Small maps are different

One map with one topic: `bin/dita` 3.4 s, `DirectHtml5` 2.7 s (median of 8; the gap also includes the shell launcher
and CLI). Repeating the build in one warm JVM (`--repeat=12`) costs about 0.55 s per build after the first 3.0 s. So for
many small builds, **keeping the JVM alive** is worth about 5x. On the user guide it is worth less: four
builds in one JVM took 51, 47, 42 and 43 s (one exploratory run).

## How DITA-OT uses Ant

Generated build files in the release, templates and samples excluded: 23 project files, 3,514 lines, 195 targets.

**Role in an HTML5 build.** Ant resolves properties and defaults, orders targets and calls Java classes in the same JVM.
One build executes 440 tasks: 29 `<pipeline>` calls take 54.2 s of a 55 s run; the other 411 take about 0.5 s together.

| Kind | Examples | Note |
|---|---|---|
| Work | `<pipeline>` with `<module>`, `<xslt>`, `<sax>` | `ExtensibleAntInvoker`; 68 uses in all build files |
| Parameters | `property` (110 runs), `condition` (57), `makeurl`, `pathconvert` | defaults and validation |
| Structure | `import` (54), `macrodef`, `antcall` | `antcall` runs in the same JVM |
| Files | `copy`, `mkdir`, `delete` | images, CSS, temp dir |
| Custom types | `ditafileset`, `jobmapper`, `isabsolute`, `dita-ot-fail`, `init-project`, `job-property` | |

**Real process boundaries.** `strace` of the HTML5 build shows five `execve` calls: the `dita` script, `uname`, `basename`,
`dirname` and `java`. Nothing is started after that. The build files fork only here:

| Where | What |
|---|---|
| `org.dita.pdf2.axf` | `<exec>` Antenna House (2 places) |
| `org.dita.pdf2.xep` | `<java fork="true">` RenderX XEP |
| `org.dita.htmlhelp` | `<exec>` the HTML Help compiler |

FOP runs in-process. PDF and HTML Help were only read, not benchmarked.

**What replacing Ant would break.** Plug-ins extend DITA-OT through Ant targets, `depends` extension points and
parameters. `DirectHtml5` honours none of them, and only supports default parameters.

## Where the time goes

Sampling profile of the unpatched build (`profile.py`, 2,298 samples): XSLT 40%, `Job.getFileInfo` 18%, tree building 16%,
XML parsing 12%, DITA-OT filters 9.5%, serialization 3%, **Ant 0.5%**. CPU exceeds wall time because of JIT and GC threads.

- **File system.** 55,000 opens in the temp directory, 438 MB written and 474 MB read, for about 18 MB of output. The disk
  is not the problem: a temp dir on tmpfs took 49.5 s (one run). The cost is parsing and serializing again at every step.
- **Lookup.** `Job.getFileInfo(URI)` scans all files when the URI is a source or result URI, once per link. The patch adds
  an index and keeps the scan for ambiguous cases.

## Bugs found in 4.4.2

1. **`store-type=memory` ignores the DITAVAL filter and publishes excluded content.** Modules look for the merged DITAVAL
   with `File.exists()`, but it is only in memory. This build got 930 extra files and 1,031 different ones, with no
   message about it. `dita-ot.patch` fixes it, along with an unsynchronized map and a missing `return` in `CacheStore`.
2. `parallel=true` logs "Failed to move ... .temp" for each topic listed but never written (457 here). Harmless, not fixed.
3. `-listener` fails with a `NullPointerException`. `TimedMain` works around it.

## Assessment

- **Worked:** an Ant-free HTML5 pipeline with byte-identical output; the index; the repaired memory store.
- **Did not work:** removing Ant as a speedup. C1-only JIT was much slower (77 s, one run). The HTML5 step only goes from
  12 s to 9 s on 4 threads: cores are about 95% busy, with little lock contention.
- **Next:** cache XML catalog lookups (12.6% of samples in the fastest configuration); run `topic-reader`, `move-meta` and
  `maplink` in parallel; send the index and DITAVAL fixes upstream; use a long-lived JVM for many small builds.
- **Opinion:** a specialized replacement for Ant is not worth building for speed: it gains nothing measurable on a large
  guide and loses plug-in compatibility. Fixing DITA-OT's store and lookups gives most of the gain in about 70 changed
  lines. Going well below 25 s needs cheaper XSLT or more cores.
- **Limits:** one guide, one filter, one machine. The patch was checked on this build only; DITA-OT's own tests were not
  run. The in-memory store keeps all topics in the heap, and its minimum heap was not measured.

## Reproduce

```sh
export WORK=/some/empty/dir
./setup.sh            # downloads DITA-OT and the guide, applies dita-ot.patch, compiles
./bench.sh            # about 15 min; N=3 rounds
python3 summarize.py $WORK/runs.tsv
```

`java/DirectHtml5.java` is the no-Ant pipeline, `java/TaskTimer.java` the per-task timer. `run.sh` and `run-direct.sh`
time one build; `steps.py` compares steps. Raw numbers are in `results-*`.
