# Build the Linux desktop bundle

From `grammar-checker/`, run

```sh
bash packaging/build.sh
unzip -o dist/isolatte-linux-x86_64.zip -d dist/
./dist/isolatte/isolatte --desktop
```

The extracted [quick start](QUICKSTART.md) also explains the CLI and persistent JSON Lines worker. The output is about 132 MB zipped and 270 MB after extraction. Keeping the directory intact lets the checker reuse its files across launches without expanding a large executable each time.

## Requirements

* Build on Linux x86-64 with Bash, `uv`, binutils, `zip` and `unzip`. Allow about 2 GB of free disk space. The initial build downloads Python 3.12.14 if needed, pinned wheels, the Proofbird assets and three license texts. This build used Python 3.12.14 with Tcl/Tk 9.0.4 on Debian 13.
* Running the bundle requires the system glibc, GCC runtime and zlib. The highest required symbol versions in the tested files were GLIBC_2.28 and GLIBCXX_3.4.22. Those are lower bounds from inspection. Only Debian 13 was tested. The editor uses Tk and requires an X11 or XWayland display. The CLI works headlessly.
* No other model or service is required. The executable loads its CPU model and local rules from the extracted directory. The file names in `_internal/.cache/pb` are part of the application, even though `.cache` is hidden on Linux.

## Verification and release

The isolated build environment and PyInstaller output live under `.cache/package/`. The builder verifies the SHA-256 digests of the model assets, packages only the INT8 weight file and support data, then extracts a fresh archive. It runs the CLI, exercises dictionary persistence and the streaming protocol with a temporary home directory, checks for unexpected model files and rejects an archive of 200 million bytes or more. The printed SHA-256 identifies that specific build. ZIP timestamps, the build environment and generated binary contents can vary.

After changes to the editor, launch the extracted binary with `--desktop`. Enter “She have two cat.”, accept both fixes and verify “She has two cats.”. Select a new domain word, click **Add word**, then reopen the app and confirm that it remembers the term. Use a temporary `HOME` to avoid changing your own dictionary.

The package includes the project license, the original Proofbird license and notice, a quantization disclosure, and upstream dependency notices. Review the model, dictionary and third-party redistribution terms for the intended release. The research-only RoBERTa and CoEdIT weights, LanguageTool, benchmark datasets, Java and conversion tools stay outside the bundle.
