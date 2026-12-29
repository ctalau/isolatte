// OASIS XML catalogs: just the parts DITA-OT's catalogs use for DTDs
// (<public>, <group>, <nextCatalog>, xml:base, prefer).
import { readFileSync } from "node:fs";
import path from "node:path";

/** Parse a catalog file into a tree of { tag, attrs, children }. */
function parseCatalog(file) {
  const text = readFileSync(file, "utf8").replace(/<!--[\s\S]*?-->/g, "").replace(/<\?[\s\S]*?\?>/g, "");
  const root = { tag: "#root", attrs: {}, children: [] };
  const stack = [root];
  const tagRe = /<(\/?)([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g;
  for (let m; (m = tagRe.exec(text)); ) {
    const [, close, name, rawAttrs, selfClose] = m;
    const tag = name.replace(/^.*:/, "");
    if (close) {
      if (stack.length < 2 || stack[stack.length - 1].tag !== tag) throw new Error(`${file}: unbalanced </${name}>`);
      stack.pop();
      continue;
    }
    const attrs = {};
    for (const a of rawAttrs.matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]] = a[2] ?? a[3];
    const el = { tag, attrs, children: [] };
    stack[stack.length - 1].children.push(el);
    if (!selfClose) stack.push(el);
  }
  if (stack.length !== 1) throw new Error(`${file}: unclosed <${stack[stack.length - 1].tag}>`);
  const cat = root.children.find((c) => c.tag === "catalog");
  if (!cat) throw new Error(`${file}: no <catalog> element`);
  return cat;
}

const cache = new Map();
function catalog(file) {
  if (!cache.has(file)) cache.set(file, parseCatalog(file));
  return cache.get(file);
}

/** Walk a catalog in document order: visit(el, base, prefer) for <public> and <nextCatalog>. */
function walk(file, visit) {
  const go = (el, base, prefer) => {
    base = path.normalize(path.join(base, el.attrs["xml:base"] ?? ""));
    prefer = el.attrs.prefer ?? prefer;
    for (const c of el.children) {
      if (c.tag === "group") go(c, base, prefer);
      else visit(c, base, prefer);
    }
  };
  go(catalog(file), path.dirname(file), "public");
}

/**
 * Every <public> entry reachable from `file`, depth first in document order
 * (a nextCatalog is entered where it appears); the first mapping of a public id wins.
 * Mirrors public_entries() in the experiment's all_shells.py.
 */
export function publicEntries(file, out = new Map(), seen = new Set()) {
  if (seen.has(file)) return out;
  seen.add(file);
  walk(file, (c, base) => {
    if (c.tag === "public") {
      if (!out.has(c.attrs.publicId)) out.set(c.attrs.publicId, path.normalize(path.join(base, c.attrs.uri)));
    } else if (c.tag === "nextCatalog") {
      publicEntries(path.normalize(path.join(base, c.attrs.catalog)), out, seen);
    }
  });
  return out;
}

/**
 * Resolve a public id the way libxml2 does for an external entity: the
 * <public> entries of a catalog first (skipped under prefer="system" when a
 * system id is given), then its nextCatalogs in order. Returns a path or null.
 */
export function resolvePublic(file, publicId, hasSystemId, seen = new Set()) {
  if (seen.has(file)) return null;
  seen.add(file);
  const next = [];
  let found = null;
  walk(file, (c, base, prefer) => {
    if (found) return;
    if (c.tag === "public" && c.attrs.publicId === publicId && !(hasSystemId && prefer === "system")) {
      found = path.normalize(path.join(base, c.attrs.uri));
    } else if (c.tag === "nextCatalog") {
      next.push(path.normalize(path.join(base, c.attrs.catalog)));
    }
  });
  if (found) return found;
  for (const n of next) {
    const r = resolvePublic(n, publicId, hasSystemId, seen);
    if (r) return r;
  }
  return null;
}
