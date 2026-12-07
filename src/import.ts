/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { parseYaml } from "./yaml-lite.js";
import { NESTED_QUANTIFIER } from "./custom-rules.js";
import { cleanText } from "./safe-text.js";

/**
 * Reads the configuration of another secret scanner and says, in plain words, what VigilSutra could carry
 * over and what it could not. Nothing in the input is run, and nothing is sent anywhere.
 */

export type ImportType = "gitleaks" | "detect-secrets" | "trufflehog";
export const IMPORT_TYPES: ImportType[] = ["gitleaks", "detect-secrets", "trufflehog"];

export interface ImportResult {
  tool: ImportType;
  /** Globs for the `ignore:` list of .vigilsutra.yml. */
  ignore: string[];
  /** Rule objects for a --rules file. */
  rules: Record<string, unknown>[];
  mapped: string[];
  notMapped: string[];
}

const MAX_RULES = 200;
const say = (s: unknown): string => cleanText(String(s), 120);

/* ---------- a small TOML reader: tables, arrays of tables, strings, numbers, booleans, arrays ---------- */

type TomlValue = string | number | boolean | TomlValue[] | { [k: string]: TomlValue };
type TomlTable = { [k: string]: TomlValue };

export function parseToml(text: string): TomlTable {
  const src = text.replace(/^﻿/, "");
  let i = 0;
  let line = 1;
  const root: TomlTable = {};
  let current: TomlTable = root;
  const fail = (why: string): never => {
    throw new Error(`line ${line}: ${why}`);
  };
  const eof = (): boolean => i >= src.length;
  const skipBlank = (): void => {
    for (;;) {
      const c = src[i];
      if (c === " " || c === "\t" || c === "\r") i++;
      else if (c === "\n") {
        line++;
        i++;
      } else if (c === "#") while (!eof() && src[i] !== "\n") i++;
      else break;
    }
  };
  const skipSpace = (): void => {
    while (src[i] === " " || src[i] === "\t") i++;
  };
  const key = (): string => {
    skipSpace();
    if (src[i] === '"' || src[i] === "'") return string() as string;
    const m = /^[A-Za-z0-9_-]+/.exec(src.slice(i, i + 200));
    if (!m) return fail("expected a key");
    i += m[0].length;
    return m[0];
  };
  const dotted = (): string[] => {
    const parts = [key()];
    skipSpace();
    while (src[i] === ".") {
      i++;
      parts.push(key());
      skipSpace();
    }
    return parts;
  };
  const string = (): string => {
    const q = src[i];
    const triple = src.startsWith(q.repeat(3), i);
    if (triple) {
      i += 3;
      if (src[i] === "\r") i++;
      if (src[i] === "\n") {
        i++;
        line++;
      }
      let out = "";
      for (;;) {
        if (eof()) fail("a multi-line string is not closed");
        if (src.startsWith(q.repeat(3), i)) {
          // Up to two more quote characters belong to the string.
          let extra = 0;
          while (src[i + 3 + extra] === q && extra < 2) extra++;
          out += q.repeat(extra);
          i += 3 + extra;
          return out;
        }
        if (q === '"' && src[i] === "\\") {
          if (src[i + 1] === "\n" || src[i + 1] === "\r") {
            i++;
            while (/\s/.test(src[i] ?? "")) {
              if (src[i] === "\n") line++;
              i++;
            }
            continue;
          }
          out += escape();
          continue;
        }
        if (src[i] === "\n") line++;
        out += src[i++];
      }
    }
    i++;
    let out = "";
    for (;;) {
      const c = src[i];
      if (c === undefined || c === "\n") return fail("a string is not closed");
      if (c === q) {
        i++;
        return out;
      }
      if (q === '"' && c === "\\") out += escape();
      else out += src[i++];
    }
  };
  const escape = (): string => {
    const c = src[i + 1];
    i += 2;
    const simple: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", '"': '"', "\\": "\\" };
    if (c in simple) return simple[c];
    if (c === "u" || c === "U") {
      const n = c === "u" ? 4 : 8;
      const hex = src.slice(i, i + n);
      if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== n) return fail("bad unicode escape");
      i += n;
      try {
        return String.fromCodePoint(parseInt(hex, 16));
      } catch {
        return fail("bad unicode escape");
      }
    }
    return fail(`unknown escape \\${c ?? ""}`);
  };
  const value = (): TomlValue => {
    skipSpace();
    const c = src[i];
    if (c === '"' || c === "'") return string();
    if (c === "[") {
      i++;
      const items: TomlValue[] = [];
      for (;;) {
        skipBlank();
        if (src[i] === "]") {
          i++;
          return items;
        }
        items.push(value());
        skipBlank();
        if (src[i] === ",") i++;
        else if (src[i] !== "]") return fail("expected , or ] in an array");
      }
    }
    if (c === "{") {
      i++;
      const t: TomlTable = {};
      for (;;) {
        skipSpace();
        if (src[i] === "}") {
          i++;
          return t;
        }
        const path = dotted();
        skipSpace();
        if (src[i] !== "=") fail("expected =");
        i++;
        assign(t, path, value());
        skipSpace();
        if (src[i] === ",") i++;
        else if (src[i] !== "}") return fail("expected , or } in an inline table");
      }
    }
    const m = /^[^\s,\]}#]+/.exec(src.slice(i, i + 100));
    if (!m) return fail("expected a value");
    i += m[0].length;
    if (m[0] === "true") return true;
    if (m[0] === "false") return false;
    const n = Number(m[0].replace(/_/g, ""));
    if (Number.isNaN(n)) return fail(`cannot read "${say(m[0])}" as a value`);
    return n;
  };
  const assign = (table: TomlTable, path: string[], v: TomlValue): void => {
    let t = table;
    for (const p of path.slice(0, -1)) {
      const next = Object.hasOwn(t, p) ? t[p] : (t[p] = {});
      if (typeof next !== "object" || next === null || Array.isArray(next)) fail(`"${say(p)}" is already a value`);
      t = next as TomlTable;
    }
    const last = path[path.length - 1];
    if (Object.hasOwn(t, last)) fail(`"${say(last)}" is set twice`);
    t[last] = v;
  };
  const open = (path: string[], array: boolean): TomlTable => {
    let t = root;
    path.forEach((p, n) => {
      const last = n === path.length - 1;
      let next = Object.hasOwn(t, p) ? t[p] : undefined;
      if (last && array) {
        if (next === undefined) next = t[p] = [];
        if (!Array.isArray(next)) fail(`"${say(p)}" is not an array of tables`);
        const fresh: TomlTable = {};
        (next as TomlValue[]).push(fresh);
        t = fresh;
        return;
      }
      if (next === undefined) next = t[p] = {};
      if (Array.isArray(next)) next = next[next.length - 1];
      if (typeof next !== "object" || next === null || Array.isArray(next)) fail(`"${say(p)}" is already a value`);
      t = next as TomlTable;
    });
    return t;
  };
  for (;;) {
    skipBlank();
    if (eof()) break;
    if (src[i] === "[") {
      const array = src[i + 1] === "[";
      i += array ? 2 : 1;
      const path = dotted();
      skipSpace();
      if (!src.startsWith(array ? "]]" : "]", i)) fail("expected ] after a table name");
      i += array ? 2 : 1;
      current = open(path, array);
    } else {
      const path = dotted();
      skipSpace();
      if (src[i] !== "=") fail("expected =");
      i++;
      assign(current, path, value());
    }
    skipSpace();
    if (src[i] === "#") while (!eof() && src[i] !== "\n") i++;
    if (!eof() && src[i] !== "\n" && src[i] !== "\r") fail("unexpected text after a value");
  }
  return root;
}

/* ---------- regular expressions and paths ---------- */

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** Go regular expressions mostly read the same in JavaScript; a few spellings differ. */
function goRegex(source: string): { pattern: string; flags: string; dropped: string[] } | undefined {
  let pattern = source;
  let flags = "";
  const dropped: string[] = [];
  for (;;) {
    const m = /^\(\?([a-zA-Z]+)\)/.exec(pattern);
    if (!m) break;
    for (const f of m[1]) {
      if (f === "i" || f === "s") flags += flags.includes(f) ? "" : f;
      else dropped.push(`flag ${f}`);
    }
    pattern = pattern.slice(m[0].length);
  }
  pattern = pattern.replace(/\(\?P</g, "(?<");
  if (/\(\?[a-zA-Z-]+[:)]/.test(pattern)) return undefined; // inline flags in the middle
  if (/\\[zAQEpPCZ]|\[\[:/.test(pattern)) return undefined; // spellings JavaScript does not have
  try {
    new RegExp(pattern, flags);
  } catch {
    return undefined;
  }
  if (NESTED_QUANTIFIER.test(pattern)) return undefined;
  return { pattern, flags, dropped };
}

/** The simple regular expressions people use for paths, as globs. Anything else is left for a person. */
export function pathToGlobs(re: string): string[] | undefined {
  if (!re || /^\(\?[a-z]+\)/.test(re)) return undefined;
  let s = re;
  let rooted = false;
  if (s.startsWith("^")) {
    rooted = true;
    s = s.slice(1);
  } else if (s.startsWith("(?:^|/)") || s.startsWith("(^|/)")) {
    s = s.slice(s.indexOf("|/)") + 3);
  } else if (/^\((?:\?:)?\.\*\??\)/.test(s)) s = s.replace(/^\((?:\?:)?\.\*\??\)/, "");
  else if (s.startsWith(".*")) s = s.replace(/^\.\*\??/, "");
  const alt = /^\(((?:[\w.\\-]+)(?:\|[\w.\\-]+)*)\)\$$/.exec(s);
  const bodies = alt ? alt[1].split("|").map((b) => `${b}$`) : [s];
  const globs: string[] = [];
  for (const body of bodies) {
    const ends = body.endsWith("$");
    const core = ends ? body.slice(0, -1) : body;
    if (!/^(?:[\w\-/]|\\\.|\.\*|\.\+)+$/.test(core)) return undefined;
    const text = core.replace(/\\\./g, "\u0001").replace(/\.\*|\.\+/g, "**").replace(/\u0001/g, ".");
    if (/\*\*\*/.test(text)) return undefined;
    if (!ends && text.endsWith("/")) globs.push(rooted ? `${text}**` : `**/${text}**`);
    else if (!ends && text.endsWith("/**")) globs.push(rooted ? text : `**/${text}`);
    else if (ends) globs.push(rooted ? text : `**/*${text}`);
    else return undefined;
  }
  return globs;
}

function allowlistParts(a: TomlTable): { paths: string[]; regexes: string[]; stopwords: string[]; commits: string[]; target: string } {
  return { paths: strings(a.paths), regexes: strings(a.regexes), stopwords: strings(a.stopwords), commits: strings(a.commits), target: typeof a.regexTarget === "string" ? a.regexTarget : "secret" };
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/* ---------- the three tools ---------- */

function fromGitleaks(text: string): ImportResult {
  const out: ImportResult = { tool: "gitleaks", ignore: [], rules: [], mapped: [], notMapped: [] };
  const toml = parseToml(text);
  const extend = toml.extend as TomlTable | undefined;
  if (extend?.useDefault === true) out.mapped.push("extend.useDefault: VigilSutra's own secret rules always run, so the default rules are covered by name, not by pattern.");
  if (extend && (typeof extend.path === "string" || Array.isArray(extend.paths))) out.notMapped.push("extend.path: a config that extends another file; import that file too.");

  const allowlists: TomlTable[] = [];
  if (toml.allowlist && typeof toml.allowlist === "object" && !Array.isArray(toml.allowlist)) allowlists.push(toml.allowlist as TomlTable);
  if (Array.isArray(toml.allowlists)) allowlists.push(...(toml.allowlists.filter((x) => typeof x === "object" && x !== null && !Array.isArray(x)) as TomlTable[]));

  const globalRegexes: string[] = [];
  let commits = 0;
  for (const list of allowlists) {
    const a = allowlistParts(list);
    if (Array.isArray(list.targetRules) && list.targetRules.length) out.notMapped.push(`An allowlist limited to rules ${list.targetRules.map(say).join(", ")} was applied to every imported rule.`);
    for (const p of a.paths) {
      const globs = pathToGlobs(p);
      if (globs) {
        out.ignore.push(...globs);
        out.mapped.push(`Path ${say(p)} is now ignore: ${globs.join(", ")}`);
      } else out.notMapped.push(`Path pattern ${say(p)} is too complex to turn into a glob; add the paths yourself.`);
    }
    commits += a.commits.length;
    for (const r of [...a.regexes, ...a.stopwords.map(escapeRe)]) {
      const g = goRegex(r);
      if (g) globalRegexes.push(g.pattern);
      else out.notMapped.push(`Allowlist regex ${say(r)} cannot be used as it stands.`);
    }
  }
  if (commits) out.notMapped.push(`${commits} allowlisted commit(s): VigilSutra has no per-commit allowlist. Review them with a baseline.`);

  const rules = Array.isArray(toml.rules) ? (toml.rules.filter((x) => typeof x === "object" && x !== null && !Array.isArray(x)) as TomlTable[]) : [];
  for (const rule of rules) {
    const name = say(rule.id ?? rule.description ?? "rule");
    if (out.rules.length >= MAX_RULES) {
      out.notMapped.push(`More than ${MAX_RULES} rules: ${name} and later ones were not imported.`);
      continue;
    }
    if (typeof rule.regex !== "string") {
      out.notMapped.push(`Rule ${name} has no regex (it matches on file path only); not imported.`);
      continue;
    }
    const g = goRegex(rule.regex);
    if (!g) {
      out.notMapped.push(`Rule ${name}: the pattern uses syntax JavaScript cannot run, or could stall a scan; rewrite it by hand.`);
      continue;
    }
    for (const d of g.dropped) out.notMapped.push(`Rule ${name}: ${d} is not supported and was dropped.`);
    const own: string[] = [];
    const ruleAllow = Array.isArray(rule.allowlists) ? rule.allowlists : rule.allowlist ? [rule.allowlist] : [];
    for (const al of ruleAllow as TomlTable[]) {
      if (typeof al !== "object" || al === null) continue;
      const a = allowlistParts(al);
      for (const r of [...a.regexes, ...a.stopwords.map(escapeRe)]) {
        const x = goRegex(r);
        if (x) own.push(x.pattern);
        else out.notMapped.push(`Rule ${name}: allowlist regex ${say(r)} cannot be used as it stands.`);
      }
      if (a.paths.length) out.notMapped.push(`Rule ${name}: ${a.paths.length} path allowlist(s) apply to this rule only; VigilSutra ignores paths for every rule, so they were not imported.`);
    }
    const excludes = [...globalRegexes, ...own];
    const id = `VS-CUSTOM-${String(out.rules.length + 1).padStart(3, "0")}`;
    const item: Record<string, unknown> = { id, title: say(rule.description ?? rule.id ?? "Imported rule"), severity: "high", pattern: g.pattern };
    if (g.flags) item.flags = g.flags;
    if (excludes.length) item.exclude = excludes.map((e) => `(?:${e})`).join("|");
    if (typeof rule.secretGroup === "number" && Number.isInteger(rule.secretGroup) && rule.secretGroup >= 0) item.secretGroup = rule.secretGroup;
    if (typeof rule.path === "string") {
      const globs = pathToGlobs(rule.path);
      if (globs) item.files = globs;
      else out.notMapped.push(`Rule ${name}: the path filter ${say(rule.path)} is too complex; the rule runs on every file.`);
    }
    if (rule.entropy !== undefined) out.notMapped.push(`Rule ${name}: entropy ${say(rule.entropy)} is not checked by custom rules.`);
    if (strings(rule.keywords).length) out.mapped.push(`Rule ${name}: keywords are only a speed-up in Gitleaks and are not needed here.`);
    out.rules.push(item);
    out.mapped.push(`Rule ${name} is now ${id} (severity high: Gitleaks rules have none, change it if you like).`);
  }
  if (globalRegexes.length) out.notMapped.push("Allowlist regexes are tested against the whole line here, Gitleaks tests the secret itself, so VigilSutra may ignore a little more.");
  return out;
}

function fromDetectSecrets(text: string): ImportResult {
  const out: ImportResult = { tool: "detect-secrets", ignore: [], rules: [], mapped: [], notMapped: [] };
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`not a JSON baseline: ${(e as Error).message}`);
  }
  const doc = (data ?? {}) as { results?: Record<string, unknown>; filters_used?: unknown; plugins_used?: unknown };
  if (typeof doc.results !== "object" || doc.results === null || Array.isArray(doc.results)) throw new Error("this does not look like a detect-secrets baseline: no results object");
  for (const f of Array.isArray(doc.filters_used) ? (doc.filters_used as Record<string, unknown>[]) : []) {
    const path = typeof f?.path === "string" ? f.path : "";
    if (/should_exclude_file/.test(path)) {
      for (const p of strings(f.pattern)) {
        const globs = pathToGlobs(p);
        if (globs) {
          out.ignore.push(...globs);
          out.mapped.push(`Excluded file pattern ${say(p)} is now ignore: ${globs.join(", ")}`);
        } else out.notMapped.push(`Excluded file pattern ${say(p)} is too complex to turn into a glob.`);
      }
    } else if (/should_exclude_(secret|line)/.test(path)) out.notMapped.push(`Filter ${say(path)} (${strings(f.pattern).length} pattern(s)) has no equivalent; review the findings it hid.`);
  }
  const files = Object.keys(doc.results);
  const entries = files.reduce((n, k) => n + (Array.isArray(doc.results![k]) ? (doc.results![k] as unknown[]).length : 0), 0);
  if (entries)
    out.notMapped.push(
      `${entries} audited secret(s) in ${files.length} file(s). A detect-secrets baseline stores a hash of each secret; VigilSutra never stores secret values. Run "vigilsutra audit", review, then "vigilsutra baseline" to accept what remains.`
    );
  if (Array.isArray(doc.plugins_used)) out.mapped.push(`${doc.plugins_used.length} detector(s) in use there; VigilSutra's built-in secret rules run regardless of this list.`);
  return out;
}

function fromTrufflehog(text: string): ImportResult {
  const out: ImportResult = { tool: "trufflehog", ignore: [], rules: [], mapped: [], notMapped: [] };
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch {
    doc = undefined;
  }
  const detectors = doc && typeof doc === "object" && !Array.isArray(doc) ? (doc as { detectors?: unknown }).detectors : undefined;
  if (Array.isArray(detectors)) {
    for (const d of detectors as Record<string, unknown>[]) {
      const name = say(d?.name ?? "detector");
      const regexes = d && typeof d.regex === "object" && d.regex !== null ? Object.values(d.regex as Record<string, unknown>).filter((x): x is string => typeof x === "string") : [];
      if (!regexes.length) {
        out.notMapped.push(`Detector ${name}: no regex found.`);
        continue;
      }
      if (regexes.length > 1) out.notMapped.push(`Detector ${name}: it combines ${regexes.length} patterns (all must match); only the first was imported.`);
      const g = goRegex(regexes[0]);
      if (!g) {
        out.notMapped.push(`Detector ${name}: the pattern uses syntax JavaScript cannot run, or could stall a scan.`);
        continue;
      }
      if (out.rules.length >= MAX_RULES) {
        out.notMapped.push(`More than ${MAX_RULES} detectors: ${name} and later ones were not imported.`);
        continue;
      }
      const id = `VS-CUSTOM-${String(out.rules.length + 1).padStart(3, "0")}`;
      out.rules.push({ id, title: name, severity: "high", pattern: g.pattern, ...(g.flags ? { flags: g.flags } : {}) });
      out.mapped.push(`Detector ${name} is now ${id}.`);
      if (d.verify !== undefined) out.notMapped.push(`Detector ${name}: verification calls a web address; VigilSutra never does.`);
    }
    return out;
  }
  // Otherwise: an --exclude-paths file, one regular expression per line.
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  for (const l of lines) {
    const globs = pathToGlobs(l);
    if (globs) {
      out.ignore.push(...globs);
      out.mapped.push(`Excluded path ${say(l)} is now ignore: ${globs.join(", ")}`);
    } else out.notMapped.push(`Excluded path ${say(l)} is too complex to turn into a glob.`);
  }
  if (!lines.length) out.notMapped.push("Nothing readable: expected a trufflehog config with detectors, or an exclude-paths file with one pattern per line.");
  return out;
}

export function importConfig(type: ImportType, text: string): ImportResult {
  const result = type === "gitleaks" ? fromGitleaks(text) : type === "detect-secrets" ? fromDetectSecrets(text) : fromTrufflehog(text);
  result.ignore = [...new Set(result.ignore)];
  return result;
}

/** A guess from the file name and the first bytes. */
export function guessType(file: string, text: string): ImportType | undefined {
  if (/\.toml$/i.test(file)) return "gitleaks";
  if (/baseline/i.test(file) || /^\s*\{[\s\S]*"plugins_used"/.test(text.slice(0, 4096))) return "detect-secrets";
  if (/trufflehog/i.test(file)) return "trufflehog";
  return undefined;
}

export function policyText(r: ImportResult, source: string): string {
  return [`# Imported from ${source} (${r.tool}) by "vigilsutra import". Review before use: ignored paths are not scanned.`, "ignore:", ...r.ignore.map((g) => `  - "${g.replace(/[\\"]/g, (c) => "\\" + c)}"`), ""].join("\n");
}

export function importReport(r: ImportResult): string {
  return [
    `Imported from ${r.tool}: ${r.ignore.length} ignored path pattern(s), ${r.rules.length} rule(s).`,
    "",
    "Carried over:",
    ...(r.mapped.length ? r.mapped.map((m) => `  + ${m}`) : ["  (nothing)"]),
    "",
    "Not carried over (needs a person):",
    ...(r.notMapped.length ? r.notMapped.map((m) => `  - ${m}`) : ["  (nothing)"]),
    ""
  ].join("\n");
}
