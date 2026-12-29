import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
import { generate } from "./generate.mjs";

if (process.platform !== "linux" || process.arch !== "x64") throw new Error("Requires Linux x86-64");
if (!process.argv[2]) throw new Error("Usage: node native/bench.mjs DITA_OT_DIR [CORPUS_DIR]");
const ot = path.resolve(process.argv[2]);
const corpus = path.resolve(process.argv[3] ?? path.join(ot, "docsrc"));
const docs = readdirSync(corpus, { recursive: true }).filter((f) => /\.dita(map)?$/i.test(f))
  .sort().map((f) => path.join(corpus, f));
assert(docs.length, "No DITA documents found");
const mib = docs.reduce((sum, f) => sum + statSync(f).size, 0) / 2 ** 20;
const here = import.meta.dirname;
const crate = path.resolve(here, "../rust");
const out = path.join(crate, "target/native");
const run = (cmd, ...args) => execFileSync(cmd, args, { cwd: out, stdio: "inherit" });

generate(ot, out, true);
run("blood", "build", "model", "--release", "--emit", "staticlib", "-o", "libbloodmodel.a");
run("cc", "-c", "model.S", "-o", "model.o");
run("ar", "rcs", "libasmmodel.a", "model.o");

// Build the same validator as a native executable in an isolated Cargo directory.
const read = (file) => readFileSync(file, "utf8");
mkdirSync(path.join(out, "src"), { recursive: true });
for (const file of ["Cargo.toml", "Cargo.lock"]) copyFileSync(path.join(crate, file), path.join(out, file));
writeFileSync(path.join(out, "src/main.rs"), read(path.join(crate, "src/lib.rs")) + "\n" + read(path.join(here, "bench.rs")));

const backends = ["rust", "blood", "asm"];
let reference;
for (const backend of backends) {
  const rust = backend === "rust";
  copyFileSync(path.join(out, rust ? "rust.rs" : "external.rs"), path.join(out, "src/generated.rs"));
  copyFileSync(path.join(rust ? path.join(crate, "src") : here, "model.rs"), path.join(out, "src/model.rs"));
  const link = rust ? [] : ["-L", "native=" + out, "-l", "static=" + backend + "model"];
  if (backend === "blood") link.push("--cfg=blood");
  run("cargo", "rustc", "--release", "--locked", "--bin", "dita-compiled-validator",
    "--", "--check-cfg=cfg(blood)", ...link);
  const exe = path.join(out, backend);
  copyFileSync(path.join(out, "target/release/dita-compiled-validator"), exe);
  const result = execFileSync(exe, ["0", ...docs], { cwd: out, encoding: "utf8", maxBuffer: 64 << 20 });
  reference ??= result;
  assert.equal(result, reference, backend + " diagnostics differ from Rust");
  console.log(backend, "verified");
}

const valid = reference.split("\n").filter((line) => line === "(0, [])").length;
console.log(`${docs.length} documents, ${valid} valid, ${mib.toFixed(3)} MiB`);
const times = { rust: [], blood: [], asm: [] };
for (let i = 0; i < 9; i++) {
  for (let j = 0; j < 3; j++) {
    const name = backends[(i + j) % 3];
    const seconds = Number(execFileSync(path.join(out, name), ["50", ...docs], { cwd: out }));
    assert(seconds > 0);
    times[name].push(seconds);
  }
}
for (const name of backends) {
  const ms = times[name].sort((a, b) => a - b).map((s) => s * 1000);
  console.log(`${name}: median ${ms[4].toFixed(3)} ms, ${(1000 * mib / ms[4]).toFixed(1)} MiB/s, samples (ms) ${ms.map((n) => n.toFixed(2)).join(" ")}`);
}
