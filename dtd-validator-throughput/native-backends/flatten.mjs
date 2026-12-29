// DTD flattener: reads a DTD shell, expands every parameter entity and
// conditional section, and returns the element, attribute and internal
// general entity declarations it ends up with. This replaces the experiment's
// libxml2-based flatten_dtd.c + gen.py's parse_dtd(), with libxml2's rules:
// the first declaration of an element, an attribute (per element) or an entity wins.
import { readFileSync } from "node:fs";
import path from "node:path";
import { resolvePublic } from "./catalog.mjs";

const NAME = /^[A-Za-z_:][\w.:-]*/;
const PE_REF = /%([A-Za-z_:][\w.:-]*);/g;

/**
 * @param {string} file   DTD shell to flatten
 * @param {string} catalogFile  root catalog used to resolve PUBLIC ids
 * @returns {{ elements: Map<string, {kind: string, spec: string}>,
 *            attlists: Map<string, Map<string, [string, string[], string, string|null]>>,
 *            entities: Map<string, string> }}
 */
export function flattenDtd(file, catalogFile) {
  const pes = new Map(); // name -> { value, base } | { file }
  const elements = new Map();
  const attlists = new Map();
  const entities = new Map();
  const where = []; // entity stack, for error messages

  const fail = (msg) => {
    throw new Error(`${msg} (in ${where.join(" > ") || file})`);
  };

  const resolveExternal = (pub, sys, base) => {
    if (pub != null) {
      const r = resolvePublic(catalogFile, pub.replace(/\s+/g, " ").trim(), sys != null);
      if (r) return r;
    }
    if (sys == null) fail(`cannot resolve PUBLIC "${pub}"`);
    if (/^[a-z][a-z0-9+.-]*:/i.test(sys) && !sys.startsWith("file:")) fail(`cannot load remote entity ${sys}`);
    return path.resolve(base, sys.replace(/^file:\/\//, ""));
  };

  const peText = (name) => {
    const pe = pes.get(name);
    if (!pe) fail(`undeclared parameter entity %${name};`);
    if (pe.file) return { text: readFileSync(pe.file, "utf8").replace(/^﻿/, ""), base: path.dirname(pe.file) };
    return { text: pe.value, base: pe.base };
  };

  /** Character references in an entity value are replaced when it is declared (XML 1.0 4.5). */
  const charRefs = (s) =>
    s.replace(/&#(x[0-9A-Fa-f]+|[0-9]+);/g, (_, n) =>
      String.fromCodePoint(n[0] === "x" ? parseInt(n.slice(1), 16) : parseInt(n, 10)),
    );

  /** Parameter entity references inside an entity value literal: replaced as-is, recursively. */
  const expandInLiteral = (s, depth = 0) => {
    if (depth > 32) fail("parameter entity recursion");
    return s.replace(PE_REF, (_, name) => {
      where.push(`%${name};`);
      const r = expandInLiteral(peText(name).text, depth + 1);
      where.pop();
      return r;
    });
  };

  /** Parameter entity references inside a declaration, outside literals: replaced padded with spaces. */
  const expandOutside = (s, depth = 0) => {
    if (depth > 32) fail("parameter entity recursion");
    let out = "";
    for (let i = 0; i < s.length; ) {
      const c = s[i];
      if (c === '"' || c === "'") {
        const j = s.indexOf(c, i + 1);
        if (j < 0) fail(`unterminated literal in declaration: ${s.slice(i, i + 60)}`);
        out += s.slice(i, j + 1);
        i = j + 1;
      } else if (c === "%") {
        const m = NAME.exec(s.slice(i + 1));
        if (m && s[i + 1 + m[0].length] === ";") {
          where.push(`%${m[0]};`);
          out += ` ${expandOutside(peText(m[0]).text, depth + 1)} `;
          where.pop();
          i += m[0].length + 2;
        } else {
          out += c;
          i++;
        }
      } else {
        out += c;
        i++;
      }
    }
    return out;
  };

  /** Split "a "b" 'c'" into words and quoted literals (quotes kept). */
  const words = (s) => {
    const out = [];
    for (let i = 0; i < s.length; ) {
      if (/\s/.test(s[i])) {
        i++;
      } else if (s[i] === '"' || s[i] === "'") {
        const j = s.indexOf(s[i], i + 1);
        out.push(s.slice(i, j + 1));
        i = j + 1;
      } else {
        let j = i;
        while (j < s.length && !/[\s"']/.test(s[j])) j++;
        out.push(s.slice(i, j));
        i = j;
      }
    }
    return out;
  };

  const entityDecl = (decl, base) => {
    const m = /^ENTITY\s+(%\s+)?([^\s%]+)\s+([\s\S]*)$/.exec(expandOutside(decl));
    if (!m) fail(`malformed declaration <!${decl.slice(0, 80)}>`);
    const [, isPe, name, rest] = m;
    const w = words(rest);
    let def;
    if (w[0][0] === '"' || w[0][0] === "'") {
      def = { value: charRefs(expandInLiteral(w[0].slice(1, -1))), base };
    } else if (w[0] === "PUBLIC" || w[0] === "SYSTEM") {
      const pub = w[0] === "PUBLIC" ? w[1].slice(1, -1) : null;
      const sys = w[0] === "PUBLIC" ? w[2]?.slice(1, -1) ?? null : w[1].slice(1, -1);
      if (!isPe) fail(`external general entities are not supported: <!${decl.slice(0, 80)}>`);
      def = { pub, sys, base };
    } else {
      fail(`malformed entity declaration <!${decl.slice(0, 80)}>`);
    }
    if (isPe) {
      if (!pes.has(name)) pes.set(name, def.value != null ? def : { file: resolveExternal(def.pub, def.sys, def.base) });
    } else if (!entities.has(name)) {
      entities.set(name, def.value);
    }
  };

  const elementDecl = (decl) => {
    const m = /^ELEMENT\s+(\S+)\s+([\s\S]*)$/.exec(expandOutside(decl));
    if (!m) fail(`malformed declaration <!${decl.slice(0, 80)}>`);
    const [, name, raw] = m;
    if (elements.has(name)) return;
    const spec = raw.replace(/\s+/g, " ").trim();
    const kind = spec === "EMPTY" ? "EMPTY" : spec === "ANY" ? "ANY" : spec.includes("#PCDATA") ? "MIXED" : "ELEMENT";
    elements.set(name, { kind, spec });
  };

  const attlistDecl = (decl) => {
    const s = expandOutside(decl);
    let i = "ATTLIST".length;
    const ws = () => {
      while (i < s.length && /\s/.test(s[i])) i++;
    };
    const word = () => {
      ws();
      const m = /^[^\s()"'>]+/.exec(s.slice(i));
      if (!m) fail(`malformed ATTLIST at "${s.slice(i, i + 40)}" in <!${decl.slice(0, 80)}>`);
      i += m[0].length;
      return m[0];
    };
    const group = () => {
      ws();
      if (s[i] !== "(") fail(`expected ( in <!${decl.slice(0, 80)}>`);
      const j = s.indexOf(")", i);
      const r = s.slice(i + 1, j).split("|").map((v) => v.trim());
      i = j + 1;
      return r;
    };
    const literal = () => {
      ws();
      const q = s[i];
      if (q !== '"' && q !== "'") fail(`expected a literal in <!${decl.slice(0, 80)}>`);
      const j = s.indexOf(q, i + 1);
      const r = s.slice(i + 1, j);
      i = j + 1;
      return r;
    };
    const elem = word();
    if (!attlists.has(elem)) attlists.set(elem, new Map());
    const decls = attlists.get(elem);
    for (ws(); i < s.length; ws()) {
      const attr = word();
      ws();
      let type;
      let values = [];
      if (s[i] === "(") {
        type = "ENUMERATION";
        values = group();
      } else {
        type = word();
        if (type === "NOTATION") values = group();
      }
      ws();
      let def;
      let value = null;
      if (s.startsWith("#REQUIRED", i)) {
        def = "REQUIRED";
        i += 9;
      } else if (s.startsWith("#IMPLIED", i)) {
        def = "IMPLIED";
        i += 8;
      } else if (s.startsWith("#FIXED", i)) {
        def = "FIXED";
        i += 6;
        value = literal();
      } else {
        def = "DEFAULT";
        value = literal();
      }
      if (!decls.has(attr)) decls.set(attr, [type, values, def, value]);
    }
  };

  const declaration = (decl, base) => {
    if (decl.startsWith("ENTITY")) entityDecl(decl, base);
    else if (decl.startsWith("ELEMENT")) elementDecl(decl);
    else if (decl.startsWith("ATTLIST")) attlistDecl(decl);
    else if (!decl.startsWith("NOTATION")) fail(`unsupported declaration <!${decl.slice(0, 80)}>`);
  };

  /** Process the markup declarations of one external subset or parameter entity. */
  const process = (text, base, depth = 0) => {
    if (depth > 64) fail("parameter entity nesting too deep");
    let include = 0;
    for (let i = 0; i < text.length; ) {
      const c = text[i];
      if (/\s/.test(c)) {
        i++;
      } else if (text.startsWith("<!--", i)) {
        const j = text.indexOf("-->", i + 4);
        if (j < 0) fail("unterminated comment");
        i = j + 3;
      } else if (text.startsWith("<?", i)) {
        const j = text.indexOf("?>", i + 2);
        if (j < 0) fail("unterminated processing instruction");
        i = j + 2;
      } else if (text.startsWith("<![", i)) {
        const open = text.indexOf("[", i + 3);
        const keyword = expandOutside(text.slice(i + 3, open)).trim();
        i = open + 1;
        if (keyword === "INCLUDE") {
          include++;
        } else if (keyword === "IGNORE") {
          for (let nest = 1; nest > 0; ) {
            const a = text.indexOf("<![", i);
            const b = text.indexOf("]]>", i);
            if (b < 0) fail("unterminated IGNORE section");
            if (a >= 0 && a < b) {
              nest++;
              i = a + 3;
            } else {
              nest--;
              i = b + 3;
            }
          }
        } else {
          fail(`conditional section keyword "${keyword}" is neither INCLUDE nor IGNORE`);
        }
      } else if (text.startsWith("]]>", i)) {
        if (!include) fail("]]> outside a conditional section");
        include--;
        i += 3;
      } else if (text.startsWith("<!", i)) {
        let j = i + 2;
        for (let q = null; j < text.length; j++) {
          const d = text[j];
          if (q) {
            if (d === q) q = null;
          } else if (d === '"' || d === "'") {
            q = d;
          } else if (d === ">") {
            break;
          }
        }
        if (j >= text.length) fail("unterminated declaration");
        declaration(text.slice(i + 2, j), base);
        i = j + 1;
      } else if (c === "%") {
        const m = NAME.exec(text.slice(i + 1));
        if (!m || text[i + 1 + m[0].length] !== ";") fail(`stray % at "${text.slice(i, i + 40)}"`);
        const { text: t, base: b } = peText(m[0]);
        where.push(`%${m[0]};`);
        process(t, b, depth + 1);
        where.pop();
        i += m[0].length + 2;
      } else {
        fail(`unexpected text "${text.slice(i, i + 40)}"`);
      }
    }
    if (include) fail("unterminated INCLUDE section");
  };

  where.push(path.basename(file));
  process(readFileSync(file, "utf8").replace(/^﻿/, ""), path.dirname(file));
  return { elements, attlists, entities };
}
