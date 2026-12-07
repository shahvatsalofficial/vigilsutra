/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parseYaml } from "./yaml-lite.js";
import { globToRegExp } from "./policy.js";
import { lineRule } from "./rules/util.js";
import { SEVERITY_ORDER, type Rule, type Severity } from "./types.js";

export interface CustomRule {
  rule: Rule;
  /** Example lines the pattern must and must not match. */
  match: string[];
  noMatch: string[];
}

const KEYS = new Set(["id", "title", "severity", "pattern", "exclude", "flags", "files", "message", "remediation", "secretGroup", "tests", "examples"]);

/** A quantified group whose only content is itself quantified, such as `(a+)+`: it can take exponential time. */
export const NESTED_QUANTIFIER = /\((?:\?:)?(?:\\.|\[(?:\\.|[^\]\\])*\]|[^()\\[\]|])[+*]\)[+*{]/;

const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

/** The raw rule objects of one file: `{"rules": [...]}`, or for YAML also a single rule at the top level. */
function rawRules(file: string): { raw: unknown; from: string }[] {
  const text = readFileSync(file, "utf8").replace(/^\uFEFF/, "");
  const yaml = /\.ya?ml$/i.test(file);
  let data: unknown;
  try {
    data = yaml ? parseYaml(text) : JSON.parse(text);
  } catch (e) {
    throw new Error(`${file}: ${(e as Error).message}`);
  }
  const doc = (data ?? {}) as { rules?: unknown; id?: unknown };
  if (yaml && doc.id !== undefined) return [{ raw: doc, from: file }];
  if (!Array.isArray(doc.rules) || !doc.rules.length) throw new Error(`${file}: expected {"rules": [ ... ]}`);
  return doc.rules.map((raw: unknown) => ({ raw, from: file }));
}

/**
 * Rules from a JSON or YAML file, or from every such file in a folder (a rule pack), named with --rules.
 * They are never read from the scanned project on their own: a pattern is code that runs against every
 * line, and a slow one can stall the scan.
 */
export function loadCustomRules(path: string): CustomRule[] {
  const folder = statSync(path).isDirectory();
  const files = folder ? readdirSync(path).filter((f) => /\.(json|ya?ml)$/i.test(f) && f !== "package.json").sort().map((f) => join(path, f)) : [path];
  if (!files.length) throw new Error(`${path}: no .json or .yml rule files`);
  const seen = new Set<string>();
  return files.flatMap(rawRules).map(({ raw: item, from }, i) => {
    const bad = (why: string): never => {
      throw new Error(`${from}: rule ${i + 1}: ${why}`);
    };
    if (typeof item !== "object" || item === null) bad("must be an object");
    const raw = item as Record<string, unknown>;
    for (const key of Object.keys(raw)) if (!KEYS.has(key)) bad(`unknown key "${key}"`);
    const { id, title, severity, pattern, exclude, flags = "", files: onFiles, message, remediation, secretGroup } = raw;
    if (typeof id !== "string" || !/^VS-CUSTOM-\d{3}$/.test(id) || seen.has(id)) bad("id must be a unique VS-CUSTOM-000 style id");
    seen.add(id as string);
    if (typeof title !== "string" || !title) bad("title is required");
    if (!SEVERITY_ORDER.includes(severity as Severity)) bad("severity must be critical|high|medium|low|info");
    if (typeof pattern !== "string" || !pattern) bad("pattern is required");
    if (typeof flags !== "string" || !/^[ius]*$/.test(flags)) bad("flags may contain only i, u and s");
    if (onFiles !== undefined && !strings(onFiles)) bad("files must be a list of globs");
    if (secretGroup !== undefined && !(Number.isInteger(secretGroup) && (secretGroup as number) >= 0)) bad("secretGroup must be a group number");
    const examples = (raw.examples ?? {}) as { bad?: unknown; good?: unknown };
    const tests = (raw.tests ?? {}) as { match?: unknown; noMatch?: unknown };
    const match = tests.match ?? examples.bad ?? [];
    const noMatch = tests.noMatch ?? examples.good ?? [];
    if (!strings(match) || !strings(noMatch)) bad("examples must be lists of strings");
    const compile = (source: unknown, name: string): RegExp => {
      if (typeof source !== "string") return bad(`${name} must be a string`);
      if (NESTED_QUANTIFIER.test(source)) return bad(`${name} nests one repetition inside another, which can stall a scan; rewrite it`);
      try {
        return new RegExp(source, flags as string);
      } catch (e) {
        return bad((e as Error).message);
      }
    };
    const re = compile(pattern, "pattern");
    const not = exclude === undefined ? undefined : compile(exclude, "exclude");
    const globs = ((onFiles as string[] | undefined) ?? []).map(globToRegExp);
    const rule: Rule = {
      id: id as string,
      version: "1.0.0",
      title: title as string,
      category: secretGroup === undefined ? "custom" : "secrets",
      agent: "Custom",
      severity: severity as Severity,
      confidence: "medium",
      status: "potential",
      description: typeof message === "string" ? message : `Custom rule from a rules file: ${title}`,
      remediation: typeof remediation === "string" ? remediation : "Follow the guidance of whoever maintains the rules file.",
      falsePositives: "Depends on the custom pattern.",
      verification: "Re-run the audit with the same --rules file.",
      applies: (f) => !globs.length || globs.some((g) => g.test(f.path)),
      check: (f) => {
        const group = secretGroup as number | undefined;
        // A match without the secret group would leave the value unredacted, so the whole match is used.
        return lineRule(f, re, { ...(group === undefined ? {} : { secretGroup: group }), ...(not ? { filter: (_m, line) => !not.test(line) } : {}) });
      }
    };
    return { rule, match: match as string[], noMatch: noMatch as string[] };
  });
}

const SLOW_MS = 500;

/** Failed examples and slow patterns, as readable messages. */
export function testCustomRules(rules: CustomRule[]): string[] {
  const failures: string[] = [];
  for (const { rule, match, noMatch } of rules) {
    const hits = (line: string): boolean => rule.check({ path: "example", name: "example", ext: "", text: line, lines: [line] }).length > 0;
    for (const line of match) if (!hits(line)) failures.push(`${rule.id}: should match: ${line}`);
    for (const line of noMatch) if (hits(line)) failures.push(`${rule.id}: should not match: ${line}`);
    // Long repetitive lines are where a slow pattern shows itself.
    const started = Date.now();
    for (const unit of ["a", "a ", "aA1_-", "= \"", "/."]) hits(unit.repeat(Math.ceil(2000 / unit.length)) + "!");
    if (Date.now() - started > SLOW_MS) failures.push(`${rule.id}: too slow on long lines; simplify the pattern`);
  }
  return failures;
}
