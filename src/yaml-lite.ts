/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The YAML a rule file needs, and nothing more: indented maps, `- ` lists, quoted and plain scalars and
 * `[a, b]` lists. Anchors, tags, block scalars and tabs are refused so a file never means something else.
 */
export function parseYaml(text: string): unknown {
  const lines = text
    .replace(/^﻿/, "")
    .split(/\r?\n/)
    .map((raw, i) => ({ raw, n: i + 1 }))
    .filter(({ raw }) => raw.trim() && !raw.trim().startsWith("#") && raw.trim() !== "---")
    .map(({ raw, n }) => {
      if (/^\s*\t/.test(raw)) throw new Error(`line ${n}: tabs are not allowed in indentation`);
      return { indent: raw.search(/\S/), body: raw.trim(), n };
    });
  let at = 0;

  const scalar = (v: string, n: number): unknown => {
    if (v.startsWith("'")) {
      const m = /^'((?:[^']|'')*)'(?:\s+#.*)?$/.exec(v);
      if (!m) throw new Error(`line ${n}: unterminated single-quoted value`);
      return m[1].replace(/''/g, "'");
    }
    if (v.startsWith('"')) {
      const m = /^("(?:[^"\\]|\\.)*")(?:\s+#.*)?$/.exec(v);
      if (!m) throw new Error(`line ${n}: unterminated double-quoted value`);
      return JSON.parse(m[1]) as string;
    }
    const plain = v.replace(/\s+#.*$/, "");
    if (/^[&*!|>%@`{]/.test(plain)) throw new Error(`line ${n}: unsupported YAML syntax; quote the value`);
    if (plain.startsWith("[")) {
      if (!plain.endsWith("]")) throw new Error(`line ${n}: unterminated list`);
      const inner = plain.slice(1, -1).trim();
      return inner ? inner.split(",").map((x) => scalar(x.trim(), n)) : [];
    }
    return /^\d+$/.test(plain) ? Number(plain) : plain;
  };

  const block = (indent: number): unknown => {
    if (lines[at].body.startsWith("- ") || lines[at].body === "-") {
      const list: unknown[] = [];
      while (at < lines.length && lines[at].indent === indent && /^-( |$)/.test(lines[at].body)) {
        const line = lines[at];
        const rest = line.body.slice(1).trim();
        if (/^[A-Za-z_][\w-]*:(\s|$)/.test(rest)) {
          // A map that starts on the dash line continues two columns in.
          lines[at] = { indent: indent + 2, body: rest, n: line.n };
          list.push(block(indent + 2));
        } else {
          at++;
          if (rest) list.push(scalar(rest, line.n));
          else list.push(at < lines.length && lines[at].indent > indent ? block(lines[at].indent) : "");
        }
      }
      return list;
    }
    const map: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    while (at < lines.length && lines[at].indent === indent) {
      const { body, n } = lines[at];
      const m = /^([A-Za-z_][\w-]*):(?:\s+(.*))?$/.exec(body);
      if (!m) throw new Error(`line ${n}: expected "key: value"`);
      if (m[1] in map) throw new Error(`line ${n}: duplicate key "${m[1]}"`);
      at++;
      if (m[2] !== undefined && m[2] !== "" && !m[2].startsWith("#")) map[m[1]] = scalar(m[2], n);
      else if (at < lines.length && (lines[at].indent > indent || (lines[at].indent === indent && lines[at].body.startsWith("- ")))) map[m[1]] = block(lines[at].indent);
      else map[m[1]] = "";
    }
    return map;
  };

  if (!lines.length) return undefined;
  const result = block(lines[0].indent);
  if (at < lines.length) throw new Error(`line ${lines[at].n}: unexpected indentation`);
  return result;
}
