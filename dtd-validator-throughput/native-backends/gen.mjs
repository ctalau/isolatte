// Compile flattened DTDs into shared tables and emit the Rust baseline.
// native/generate.mjs consumes the same tables for Blood and assembly.
//
// Every content model becomes a minimized DFA over element ids (Glushkov
// automaton -> subset construction -> Moore minimization). DFAs, attribute
// declarations and attribute lists are deduplicated across all doctype shells,
// so the shells share one set of tables and differ only in their per-element
// index rows. Each DTD file is compiled once; every public id that names it is
// an alias for the same row set.

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const cmpPairs = (x, y) => cmp(x[0], y[0]) || cmp(x[1], y[1]);

// ---------------------------------------------------------------- content models

const TOKEN = /\s*(#PCDATA|[()|,?*+]|[^\s()|,?*+]+)/y;

function tokens(s) {
  const out = [];
  s = s.trim();
  TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < s.length) {
    const m = TOKEN.exec(s);
    if (!m) throw new Error(`cannot tokenize content model "${s}"`);
    out.push(m[1]);
  }
  return out;
}

/** Content model -> tree of ["name", n] | ["pcdata"] | ["seq"|"or", kids] | [op, kid]. */
function parseModel(toks) {
  let pos = 0;
  const particle = () => {
    const t = toks[pos];
    let node;
    if (t === "(") {
      pos++;
      const kids = [particle()];
      let sep = null;
      while (toks[pos] === "|" || toks[pos] === ",") {
        sep = toks[pos++];
        kids.push(particle());
      }
      if (toks[pos] !== ")") throw new Error(`expected ) in content model at ${toks.slice(pos).join(" ")}`);
      pos++;
      node = [sep === "|" ? "or" : "seq", kids];
    } else if (t === "#PCDATA") {
      pos++;
      node = ["pcdata"];
    } else {
      pos++;
      node = ["name", t];
    }
    if (pos < toks.length && "?*+".includes(toks[pos])) node = [toks[pos++], node];
    return node;
  };
  const tree = particle();
  if (pos !== toks.length) throw new Error(`trailing tokens in content model: ${toks.slice(pos).join(" ")}`);
  return tree;
}

function expandEntities(raw) {
  // Replacement text of each entity with character and entity references
  // resolved, so the runtime only needs one lookup.
  const ref = /&(#x[0-9A-Fa-f]+|#[0-9]+|[^;\s]+);/g;
  const done = new Map();
  const expand = (name, depth = 0) => {
    if (!done.has(name)) {
      if (depth >= 16) throw new Error(`entity recursion at ${name}`);
      if (!raw.has(name)) throw new Error(`undefined entity &${name};`);
      const v = raw.get(name).replace(ref, (_, r) => {
        if (r.startsWith("#x")) return String.fromCodePoint(parseInt(r.slice(2), 16));
        if (r.startsWith("#")) return String.fromCodePoint(parseInt(r.slice(1), 10));
        return expand(r, depth + 1);
      });
      if (v.includes("<")) throw new Error(`entity ${name} contains markup: not supported`);
      done.set(name, v);
    }
    return done.get(name);
  };
  return new Map([...raw.keys()].map((n) => [n, expand(n)]));
}

// ---------------------------------------------------------------- automata

function glushkov(tree) {
  const symbols = [];
  const follow = [];
  const union = (sets) => new Set(sets.flatMap((s) => [...s]));
  const walk = (node) => {
    const kind = node[0];
    if (kind === "name") {
      const p = symbols.length;
      symbols.push(node[1]);
      follow.push(new Set());
      return [new Set([p]), new Set([p]), false];
    }
    if (kind === "pcdata") return [new Set(), new Set(), true];
    if ("?*+".includes(kind)) {
      const [f, l, nl] = walk(node[1]);
      if (kind !== "?") for (const p of l) for (const q of f) follow[p].add(q);
      return [f, l, nl || kind !== "+"];
    }
    const parts = node[1].map(walk);
    if (kind === "or") {
      return [union(parts.map((p) => p[0])), union(parts.map((p) => p[1])), parts.some((p) => p[2])];
    }
    const first = new Set();
    let nullable = true;
    for (const [f, , nl] of parts) {
      if (nullable) for (const x of f) first.add(x);
      nullable = nullable && nl;
    }
    const last = new Set();
    let tail = true;
    for (const [, l, nl] of [...parts].reverse()) {
      if (tail) for (const x of l) last.add(x);
      tail = tail && nl;
    }
    for (let i = 0; i < parts.length - 1; i++) {
      for (const p of parts[i][1]) {
        for (let j = i + 1; j < parts.length; j++) {
          for (const q of parts[j][0]) follow[p].add(q);
          if (!parts[j][2]) break;
        }
      }
    }
    return [first, last, nullable];
  };
  const [first, last, nullable] = walk(tree);
  return { symbols, first, last, follow, nullable };
}

/** Subset construction. State 0 = start; any other state = the set of positions just consumed. */
function positionsDfa({ symbols, first, last, follow, nullable }) {
  const states = [null];
  const index = new Map([["start", 0]]);
  const trans = [];
  const finals = [];
  for (let k = 0; k < states.length; k++) {
    const cur = states[k];
    const next = cur === null ? first : new Set(cur.flatMap((p) => [...follow[p]]));
    finals.push(cur === null ? nullable : cur.some((p) => last.has(p)));
    const moves = new Map();
    for (const p of next) {
      if (!moves.has(symbols[p])) moves.set(symbols[p], []);
      moves.get(symbols[p]).push(p);
    }
    const out = new Map();
    for (const [sym, ps] of moves) {
      ps.sort((a, b) => a - b);
      const key = ps.join(",");
      if (!index.has(key)) {
        index.set(key, states.length);
        states.push(ps);
      }
      out.set(sym, index.get(key));
    }
    trans.push(out);
  }
  return [finals, trans];
}

/** Moore minimization; blocks renumbered in BFS order from the start state (canonical form). */
function minimize(finals, trans) {
  const n = finals.length;
  let block = finals.map((f) => (f ? 1 : 0));
  for (;;) {
    const ids = new Map();
    const next = [];
    for (let s = 0; s < n; s++) {
      const sig = JSON.stringify([block[s], [...trans[s]].map(([a, t]) => [a, block[t]]).sort(cmpPairs)]);
      if (!ids.has(sig)) ids.set(sig, ids.size);
      next.push(ids.get(sig));
    }
    if (ids.size === new Set(block).size) break;
    block = next;
  }
  const rep = new Map();
  for (let s = 0; s < n; s++) if (!rep.has(block[s])) rep.set(block[s], s);
  const order = [];
  const seen = new Map();
  const queue = [block[0]];
  while (queue.length) {
    const b = queue.shift();
    if (seen.has(b)) continue;
    seen.set(b, order.length);
    order.push(b);
    for (const [, t] of [...trans[rep.get(b)]].sort(cmpPairs)) if (!seen.has(block[t])) queue.push(block[t]);
  }
  const mfinals = order.map((b) => finals[rep.get(b)]);
  const mtrans = order.map((b) => new Map([...trans[rep.get(b)]].map(([a, t]) => [a, seen.get(block[t])])));
  return [mfinals, mtrans];
}

const dfa = (tree) => minimize(...positionsDfa(glushkov(tree)));

// ---------------------------------------------------------------- tables

const KIND = { EMPTY: 1, ANY: 2, MIXED: 3, ELEMENT: 4 };
const ATYPE = { CDATA: 0, ID: 1, IDREF: 2, IDREFS: 3, ENTITY: 4, ENTITIES: 5, NMTOKEN: 6, NMTOKENS: 7, ENUMERATION: 8, NOTATION: 9 };
const ADEF = { IMPLIED: 0, REQUIRED: 1, FIXED: 2, DEFAULT: 3 };
const NONE16 = 0xffff;

/** Assigns ids in first-seen order; keyOf turns a value into a Map key. */
function interner(keyOf = (x) => x) {
  const items = [];
  const index = new Map();
  const intern = (x) => {
    const k = keyOf(x);
    if (!index.has(k)) {
      index.set(k, items.length);
      items.push(x);
    }
    return index.get(k);
  };
  intern.items = items;
  intern.index = index;
  return intern;
}

/**
 * @param shells [[publicId, dtdFile]] in dtdmap order
 * @param flatten (dtdFile) -> { elements, attlists, entities } from flatten.mjs
 */
export function build(shells, flatten) {
  const elems = interner();
  const attrs = interner();
  const strs = interner();
  const tupleKey = (t) => t.join(",");
  const enums = interner(tupleKey);
  const adecls = interner(tupleKey);
  const alists = interner(tupleKey);
  const dfaByTree = new Map();
  const dfaBySig = new Map();
  const stateFinal = [];
  const stateTrans = [];

  const parsed = [];
  const rowOfPath = new Map();
  const shellRows = [];
  for (const [pub, file] of shells) {
    if (rowOfPath.has(file)) {
      shellRows.push([pub, rowOfPath.get(file)]);
      continue;
    }
    rowOfPath.set(file, parsed.length);
    shellRows.push([pub, parsed.length]);
    const flat = flatten(file);
    const e = new Map();
    for (const [name, { kind, spec }] of flat.elements) {
      e.set(name, [kind, kind === "MIXED" || kind === "ELEMENT" ? parseModel(tokens(spec)) : null]);
    }
    const a = flat.attlists;
    parsed.push([e, a, expandEntities(flat.entities)]);
    for (const name of [...e.keys()].sort(cmp)) elems(name);
    for (const el of [...a.keys()].sort(cmp)) for (const an of [...a.get(el).keys()].sort(cmp)) attrs(an);
  }
  // Names used in content models but never declared still need ids.
  for (const [e] of parsed) {
    for (const [, tree] of e.values()) {
      const stack = tree ? [tree] : [];
      while (stack.length) {
        const n = stack.pop();
        if (n[0] === "name") elems(n[1]);
        else if (n[0] === "seq" || n[0] === "or") stack.push(...n[1]);
        else if ("?*+".includes(n[0])) stack.push(n[1]);
      }
    }
  }

  const globalDfa = (tree) => {
    if (tree === null) tree = ["pcdata"];
    const key = JSON.stringify(tree);
    if (!dfaByTree.has(key)) {
      const [finals, trans] = dfa(tree);
      const sig = JSON.stringify([finals, trans.map((t) => [...t].sort(cmpPairs))]);
      if (!dfaBySig.has(sig)) {
        const base = stateFinal.length;
        finals.forEach((f, i) => {
          stateFinal.push(f);
          stateTrans.push([...trans[i]].map(([s, d]) => [elems(s), base + d]).sort(cmpPairs));
        });
        dfaBySig.set(sig, base);
      }
      dfaByTree.set(key, dfaBySig.get(sig));
    }
    return dfaByTree.get(key);
  };

  const emptyAlist = alists([]);
  let rows = [];
  for (const [e, a, ents] of parsed) {
    const n = elems.items.length;
    const kind = new Array(n).fill(0);
    const start = new Array(n).fill(0);
    const alist = new Array(n).fill(null);
    const nreq = new Array(n).fill(0);
    for (const [name, [k, tree]] of e) {
      const i = elems.index.get(name);
      kind[i] = KIND[k];
      start[i] = k === "MIXED" || k === "ELEMENT" ? globalDfa(tree) : 0;
    }
    for (const [el, decls] of a) {
      if (!elems.index.has(el)) continue;
      const row = [];
      for (const [an, [atype, values, def, value]] of decls) {
        const eid = values.length ? enums(values.map((v) => strs(v))) : NONE16;
        const fid = def === "FIXED" ? strs(value) : NONE16;
        // The default or fixed value, for the Schematron validator's attribute defaults.
        const vid = value === null ? NONE16 : strs(value);
        if (!(atype in ATYPE)) throw new Error(`unknown attribute type ${atype} for ${el}/@${an}`);
        row.push(adecls([attrs.index.get(an), ATYPE[atype], ADEF[def], eid, fid, vid]));
      }
      row.sort((x, y) => adecls.items[x][0] - adecls.items[y][0]);
      const i = elems.index.get(el);
      alist[i] = alists(row);
      nreq[i] = row.filter((d) => adecls.items[d][2] === ADEF.REQUIRED).length;
    }
    rows.push([kind, start, alist, nreq, [...ents].sort(cmpPairs)]);
  }
  // Element ids grow while the rows are built (undeclared content-model
  // names); pad the earlier rows to the final width.
  const n = elems.items.length;
  const pad = (xs, v) => xs.concat(new Array(n - xs.length).fill(v));
  rows = rows.map(([k, st, al, nr, en]) => [pad(k, 0), pad(st, 0), pad(al, null), pad(nr, 0), en]);
  return {
    elems: elems.items, attrs: attrs.items, strs: strs.items, enums: enums.items,
    adecls: adecls.items, alists: alists.items, emptyAlist,
    stateFinal, stateTrans, rows, shells: shellRows,
  };
}

const flatOffsets = (lists) => {
  const off = [0];
  const flat = [];
  for (const l of lists) {
    flat.push(...l);
    off.push(flat.length);
  }
  return [off, flat];
};

// ---------------------------------------------------------------- Rust emitter

/** Python's json.dumps (ensure_ascii) for a string. */
const pyJson = (s) => JSON.stringify(s).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

function rustStr(s) {
  let out = '"';
  for (const c of s) {
    const o = c.codePointAt(0);
    out += o >= 0x20 && o < 0x7f && c !== '"' && c !== "\\" ? c : `\\u{${o.toString(16)}}`;
  }
  return out + '"';
}

function rustBytes(s) {
  if (!/^[\x00-\x7f]*$/.test(s)) return `&[${[...Buffer.from(s, "utf8")].join(",")}]`;
  let out = 'b"';
  for (const c of s) out += /[A-Za-z0-9:\-._]/.test(c) ? c : `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`;
  return out + '"';
}

function arr(name, ty, xs, perLine = 24) {
  const lines = [];
  for (let i = 0; i < xs.length; i += perLine) lines.push(xs.slice(i, i + perLine).map((x) => String(Number(x))).join(","));
  return `pub static ${name}: [${ty}; ${xs.length}] = [\n${lines.join(",\n")}\n];\n`;
}

export function emitRust(t, header, { externalModel = false } = {}) {
  const w = [
    `// @generated by ${header} from the flattened DITA DTDs. Do not edit.\n`,
    `pub const NONE: u16 = ${NONE16};\n`,
    `pub const ELEM_NAMES: &[&str] = &[${t.elems.map(pyJson).join(",")}];\n`,
    `pub const ATTR_NAMES: &[&str] = &[${t.attrs.map(pyJson).join(",")}];\n`,
    `pub const STRS: &[&[u8]] = &[${t.strs.map(rustBytes).join(",")}];\n`,
  ];
  // Name -> id: the ids sorted by (byte length, bytes), with the range of each length, searched by bisection.
  // (A `match` on the names compiles to one function of 80 KB of wasm.)
  const enc = new TextEncoder();
  const cmpBytes = (a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  };
  w.push(
    "#[inline]\nfn find_name(names: &[&str], by_len: &[u16], len_off: &[u32], name: &[u8]) -> u16 {\n" +
      "    let n = name.len();\n    if n + 1 >= len_off.len() {\n        return NONE;\n    }\n" +
      "    let ids = &by_len[len_off[n] as usize..len_off[n + 1] as usize];\n" +
      "    match ids.binary_search_by(|&id| names[id as usize].as_bytes().cmp(name)) {\n" +
      "        Ok(i) => ids[i],\n        Err(_) => NONE,\n    }\n}\n",
  );
  for (const [fn, names, table] of [["elem_id", t.elems, "ELEM"], ["attr_id", t.attrs, "ATTR"]]) {
    const bytes = names.map((n) => enc.encode(n));
    const order = names.map((_, i) => i).sort((a, b) => bytes[a].length - bytes[b].length || cmpBytes(bytes[a], bytes[b]));
    const maxLen = Math.max(0, ...bytes.map((b) => b.length));
    const off = [];
    let k = 0;
    for (let len = 0; len <= maxLen + 1; len++) {
      while (k < order.length && bytes[order[k]].length < len) k++;
      off.push(k);
    }
    w.push(arr(`${table}_BY_LEN`, "u16", order), arr(`${table}_LEN_OFF`, "u32", off));
    w.push(`#[inline]\npub fn ${fn}(name: &[u8]) -> u16 {\n    find_name(${table}_NAMES, &${table}_BY_LEN, &${table}_LEN_OFF, name)\n}\n`);
  }
  const [eoff, eflat] = flatOffsets(t.enums);
  w.push(arr("ENUM_OFF", "u32", eoff), arr("ENUM_VALS", "u16", eflat));
  const ad = t.adecls;
  w.push(
    arr("AD_ATTR", "u16", ad.map((d) => d[0])), arr("AD_TYPE", "u8", ad.map((d) => d[1])),
    arr("AD_DEFAULT", "u8", ad.map((d) => d[2])), arr("AD_ENUM", "u16", ad.map((d) => d[3])),
    arr("AD_FIXED", "u16", ad.map((d) => d[4])), arr("AD_VALUE", "u16", ad.map((d) => d[5])),
  );
  if (!externalModel) {
    const [loff, lflat] = flatOffsets(t.alists);
    w.push(arr("ALIST_OFF", "u32", loff), arr("ALIST", "u16", lflat));
    const [toff, tflat] = flatOffsets(t.stateTrans);
    w.push(
      `pub static STATE_FINAL: [bool; ${t.stateFinal.length}] = [${t.stateFinal.map((f) => (f ? "true" : "false")).join(",")}];\n`,
      arr("TRANS_OFF", "u32", toff), arr("TRANS_SYM", "u16", tflat.map((x) => x[0])),
      arr("TRANS_NEXT", "u32", tflat.map((x) => x[1])),
    );
  }
  w.push(
    "pub struct Shell {\n    pub public_id: &'static str,\n    pub kind: &'static [u8],\n" +
      "    pub start: &'static [u32],\n    pub alist: &'static [u16],\n    pub nreq: &'static [u8],\n" +
      "    /// Internal general entities (name, fully expanded replacement text), sorted.\n" +
      "    pub entities: &'static [(&'static str, &'static str)],\n}\n",
  );
  t.rows.forEach(([kind, start, alist, nreq, ents], i) => {
    alist = alist.map((a) => (a === null ? t.emptyAlist : a));
    w.push(
      arr(`S${i}_KIND`, "u8", kind), arr(`S${i}_START`, "u32", start),
      arr(`S${i}_ALIST`, "u16", alist), arr(`S${i}_NREQ`, "u8", nreq),
      `pub static S${i}_ENTITIES: &[(&str, &str)] = &[${ents.map(([n, v]) => `(${rustStr(n)},${rustStr(v)})`).join(",")}];\n`,
    );
  });
  w.push("pub static SHELLS: &[Shell] = &[\n");
  for (const [pub, i] of t.shells) {
    w.push(
      `    Shell { public_id: ${pyJson(pub)}, kind: &S${i}_KIND, start: &S${i}_START, ` +
        `alist: &S${i}_ALIST, nreq: &S${i}_NREQ, entities: S${i}_ENTITIES },\n`,
    );
  }
  w.push("];\n");
  return w.join("");
}

export function stats(t) {
  const transitions = t.stateTrans.reduce((s, x) => s + x.length, 0);
  return (
    `shells=${t.rows.length} elements=${t.elems.length} attributes=${t.attrs.length} attr_decls=${t.adecls.length} ` +
    `attr_lists=${t.alists.length} enums=${t.enums.length} dfa_states=${t.stateFinal.length} transitions=${transitions}`
  );
}
