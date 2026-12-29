import { readFileSync, writeFileSync, mkdirSync, copyFileSync } from "node:fs";
import path from "node:path";
import { flattenDtd } from "../flatten.mjs";
import { build, emitRust, stats } from "../gen.mjs";
import { ditaShells } from "../shells.mjs";

const source = (name) => readFileSync(new URL(name, import.meta.url), "utf8");

function pairs(rows) {
  const offsets = [0], records = [];
  for (const row of rows) {
    for (const [key, value] of row) records.push(key, value);
    offsets.push(records.length / 2);
  }
  return [offsets, records];
}

function words(values) {
  const bytes = Buffer.alloc(values.length * 2);
  values.forEach((v, i) => {
    if (!Number.isInteger(v) || v < 0 || v >= 65535) throw new RangeError(`invalid model word ${v}`);
    bytes.writeUInt16LE(v, 2 * i);
  });
  return bytes;
}

function bloodLiteral(bytes, flags) {
  // Array literals materialize a stack copy per lookup in Blood 0.0.26.
  // Strings stay in read-only memory. Encode each word in three ASCII bytes.
  const ascii = flags ? bytes : Buffer.alloc(bytes.length / 2 * 3);
  if (!flags) {
    for (let i = 0, j = 0; i < bytes.length; i += 2) {
      const n = bytes.readUInt16LE(i);
      ascii[j++] = n & 127;
      ascii[j++] = (n >> 7) & 127;
      ascii[j++] = n >> 14;
    }
  }
  return '"' + ascii.toString("hex").replace(/../g, "\\x$&") + '"';
}

export function generate(ot, out, benchmark = false) {
  const t = build(ditaShells(ot), (file) => flattenDtd(file, path.join(ot, "catalog-dita.xml")));
  console.log(stats(t));
  const [to, tr] = pairs(t.stateTrans);
  const attributes = t.alists.map((list) => list.map((d) => [t.adecls[d][0], d]));
  const [ao, ar] = pairs(attributes);
  const data = {
    TRANS_OFF: words(to), TRANS: words(tr), ATTR_OFF: words(ao), ATTR: words(ar),
    FLAGS: Buffer.from(t.stateFinal),
  };
  mkdirSync(out, { recursive: true });
  let asm = source("model.S");
  const blood = source("model.blood").replace(/\b(TRANS_OFF|TRANS|ATTR_OFF|ATTR|FLAGS)\b/g,
    (name) => bloodLiteral(data[name], name === "FLAGS"));
  for (const [name, bytes] of Object.entries(data)) {
    asm += `\n.balign 4\n${name}:\n`;
    for (let i = 0; i < bytes.length; i += 32) asm += `.byte ${bytes.subarray(i, i + 32).join(",")}\n`;
  }
  writeFileSync(path.join(out, "model.S"), asm);
  writeFileSync(path.join(out, "model.blood"), blood);
  copyFileSync(new URL("package.blood", import.meta.url), path.join(out, "package.blood"));
  if (!benchmark) {
    // The host needs names, shell start states, attribute types and entity values.
    const { stateFinal, stateTrans, alists, ...metadata } = t;
    writeFileSync(path.join(out, "metadata.json"), JSON.stringify(metadata));
    return;
  }
  for (const backend of ["rust", "external"]) {
    writeFileSync(path.join(out, backend + ".rs"), emitRust(t, "native/generate.mjs", { externalModel: backend === "external" }));
  }
  // Independent expected results, including missing keys and non-accepting states.
  const expected = [t.stateFinal.length, t.elems.length, t.alists.length, t.attrs.length];
  for (const [rows, width] of [[t.stateTrans, t.elems.length], [attributes, t.attrs.length]]) {
    for (const row of rows) {
      const entries = new Map(row);
      for (let i = 0; i < width; i++) expected.push(entries.get(i) ?? 65535);
    }
  }
  writeFileSync(path.join(out, "expected"), Buffer.concat([Buffer.from(new Uint16Array(expected).buffer), data.FLAGS]));
}

if (import.meta.main) {
  if (!process.argv[2] || !process.argv[3]) throw new Error("Usage: node native/generate.mjs DITA_OT_DIR OUTPUT_DIR");
  generate(path.resolve(process.argv[2]), path.resolve(process.argv[3]));
}
