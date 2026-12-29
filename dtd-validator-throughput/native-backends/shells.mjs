// Find every DITA 1.3, DITA 2.0 and LwDITA document-type shell that DITA-OT ships.
// A port of all_shells.py from isolatte/dtd-validator-throughput.
import { readdirSync } from "node:fs";
import path from "node:path";
import { publicEntries } from "./catalog.mjs";

export const PLUGINS = [
  "org.oasis-open.dita.v1_3/dtd",
  "org.oasis-open.dita.v2_0/dtd",
  "org.oasis-open.dita.techcomm.v2_0",
  "org.oasis-open.xdita.v0_3_0",
];
// DITA 1.3 kept "Glossary" as an alias of the glossentry shell; DITA 2.0 dropped
// it, but documents (e.g. ScriptoriumDev/LearningDITA) still use the 2.x form.
const ALIASES = {
  "-//OASIS//DTD DITA 2.x Glossary//EN": "-//OASIS//DTD DITA 2.x Glossary Entry//EN",
  "-//OASIS//DTD DITA 2.0 Glossary//EN": "-//OASIS//DTD DITA 2.0 Glossary Entry//EN",
};

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function catalogsUnder(dir) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true, recursive: true })) {
    if (e.isFile() && /^catalog.*\.xml$/.test(e.name)) out.push(path.join(e.parentPath ?? e.path, e.name));
  }
  return out.sort(cmp);
}

/**
 * @returns [[publicId, dtdFile]], grouped by DTD file (files sorted), public ids
 * sorted within a file: the order the compiled shells are numbered in.
 */
export function ditaShells(ditaOtDir) {
  const plugins = path.join(ditaOtDir, "plugins");
  const entries = new Map();
  const seen = new Set();
  for (const p of PLUGINS) for (const cat of catalogsUnder(path.join(plugins, p))) publicEntries(cat, entries, seen);
  // Document-type shells only: DTD public ids naming a .dtd (not .mod/.ent), no DITAVAL.
  const shells = new Map(
    [...entries].filter(([pub, file]) => pub.includes("//DTD ") && file.endsWith(".dtd") && !file.toLowerCase().includes("ditaval")),
  );
  for (const [alias, target] of Object.entries(ALIASES)) {
    if (!shells.has(target)) throw new Error(`alias target ${target} is not a DITA-OT shell`);
    if (!shells.has(alias)) shells.set(alias, shells.get(target));
  }
  const byFile = new Map();
  for (const [pub, file] of [...shells].sort((a, b) => cmp(a[0], b[0]))) {
    if (!byFile.has(file)) byFile.set(file, []);
    byFile.get(file).push(pub);
  }
  return [...byFile].sort((a, b) => cmp(a[0], b[0])).flatMap(([file, pubs]) => pubs.map((pub) => [pub, file]));
}

/** '-//OASIS//DTD DITA 2.x Learning Plan//EN' -> ['Learning Plan', 'DITA 2.0'] (from build_page.py). */
export function describeShell(pub) {
  let name = pub.replace(/^-\/\/OASIS\/\/DTD /, "").replace(/\/\/EN$/, "");
  if (name.startsWith("LIGHTWEIGHT DITA ")) return [name.slice("LIGHTWEIGHT DITA ".length), "LwDITA"];
  if (name.startsWith("DITA ")) name = name.slice(5);
  for (const [tag, group] of [["2.0 ", "DITA 2.0"], ["2.x ", "DITA 2.0"], ["1.3 ", "DITA 1.3"], ["1.x ", "DITA 1.3"]]) {
    if (name.startsWith(tag)) return [name.slice(tag.length), group];
  }
  return [name, "DITA 1.3"]; // unversioned ids resolve to DITA 1.3 in DITA-OT
}
