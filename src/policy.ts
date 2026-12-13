/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import type { Severity } from "./types.js";

export interface Waiver {
  ruleId: string;
  path: string;
  owner: string;
  /** Inclusive last day, YYYY-MM-DD, compared in UTC. */
  until: string;
  /** Limits the waiver to one line. */
  line?: number;
  reason?: string;
}

export interface Policy {
  ignore: string[];
  maxFileSize: number;
  maxFiles: number;
  timeLimitMs: number;
  failOn?: Severity;
  disableRules: string[];
  waivers: Waiver[];
  /** Theme of the HTML report when --theme is not given. */
  reportTheme?: "auto" | "light" | "dark" | "mix";
  /** Days before the end of support from which VS-EOL-002 and `eol` warn. Default 90. */
  eolWarnDays?: number;
  /** Fail `audit` and `eol` when something is past end of life. */
  eolFail?: boolean;
  /** Days a finding of each severity may stay open; used by `evidence`. */
  sla?: Partial<Record<Severity, number>>;
  /** Hours a newly published release must age before it is quiet. Needs `.vigilsutra/publish-times.json`. */
  minReleaseAgeHours?: number;
  /** Honour `vigilsutra-ignore` comments. Off by default: a pull request could add one. */
  allowInlineIgnores?: boolean;
  /** Where the policy came from; reported so a hostile project policy cannot silently narrow a scan. */
  source?: string;
  userIgnores?: number;
}

export const DEFAULT_IGNORE = [
  "**/.git/**",
  "**/node_modules/**",
  "**/.venv/**",
  "**/venv/**",
  "**/__pycache__/**",
  "**/coverage/**",
  "**/.next/**",
  "**/target/**",
  "**/.cache/**",
  "**/.angular/**",
  "**/.turbo/**",
  "**/.nuxt/**",
  "**/.svelte-kit/**",
  "**/.mypy_cache/**",
  "**/.pytest_cache/**",
  "**/.ruff_cache/**",
  "**/.tox/**",
  "**/vigilsutra-report/**",
  "**/vigilsutra-evidence/**",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml"
];

/** Generated and vendored files ship to users, so secret rules read them. Every other rule skips them. */
export const SECRETS_ONLY = ["**/dist/**", "**/build/**", "**/out/**", "**/vendor/**", "*.min.js"];

export const DEFAULT_POLICY: Policy = {
  ignore: DEFAULT_IGNORE,
  maxFileSize: 1024 * 1024,
  maxFiles: 20000,
  timeLimitMs: 60000,
  disableRules: [],
  waivers: []
};

/**
 * Parses the small YAML subset used by .vigilsutra.yml:
 * `key: scalar` and `key:` followed by `- item` lines. Comments start with `#`.
 * Anything else is rejected so a typo never silently widens or narrows scope.
 */
export function parsePolicy(text: string): Partial<Policy> {
  const out: Record<string, string | string[]> = {};
  let listKey: string | null = null;
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/); // Windows editors add a byte-order mark
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].replace(/\s+#.*$/, "").replace(/^#.*$/, "");
    if (!raw.trim()) continue;
    const item = /^\s+-\s+(.+)$/.exec(raw);
    if (item && listKey) {
      (out[listKey] as string[]).push(stripQuotes(item[1].trim()));
      continue;
    }
    const kv = /^([A-Za-z][A-Za-z0-9_.]*):\s*(.*)$/.exec(raw);
    if (!kv) throw new Error(`.vigilsutra.yml line ${i + 1}: unsupported syntax`);
    if (kv[2] === "") {
      listKey = kv[1];
      out[listKey] = [];
    } else {
      listKey = null;
      out[kv[1]] = stripQuotes(kv[2].trim());
    }
  }
  const known = new Set(["ignore", "maxFileSize", "maxFiles", "timeLimitMs", "failOn", "disableRules", "waivers", "version", "allowInlineIgnores", "report.theme", "eol.warnDays", "eol.fail", "sla.critical", "sla.high", "sla.medium", "sla.low", "supply.minReleaseAgeHours"]);
  for (const k of Object.keys(out)) if (!known.has(k)) throw new Error(`.vigilsutra.yml: unknown key "${k}"`);
  const p: Partial<Policy> = {};
  if (Array.isArray(out.ignore)) p.ignore = out.ignore;
  if (Array.isArray(out.disableRules)) p.disableRules = out.disableRules;
  if (Array.isArray(out.waivers)) p.waivers = out.waivers.map(parseWaiver);
  for (const k of ["maxFileSize", "maxFiles", "timeLimitMs"] as const) {
    if (typeof out[k] === "string") {
      const n = Number(out[k]);
      if (!Number.isInteger(n) || n <= 0) throw new Error(`.vigilsutra.yml: ${k} must be a positive integer`);
      p[k] = n;
    }
  }
  if (typeof out.allowInlineIgnores === "string") {
    if (!["true", "false"].includes(out.allowInlineIgnores)) throw new Error(`.vigilsutra.yml: allowInlineIgnores must be true or false`);
    p.allowInlineIgnores = out.allowInlineIgnores === "true";
  }
  const age = out["supply.minReleaseAgeHours"];
  if (age !== undefined) {
    if (typeof age !== "string" || !/^\d{1,4}$/.test(age) || Number(age) === 0) throw new Error(".vigilsutra.yml: supply.minReleaseAgeHours must be a whole number of hours from 1 to 9999");
    p.minReleaseAgeHours = Number(age);
  }
  const warn = out["eol.warnDays"];
  if (warn !== undefined) {
    if (typeof warn !== "string" || !/^\d{1,4}$/.test(warn)) throw new Error(`.vigilsutra.yml: eol.warnDays must be a whole number of days from 0 to 9999`);
    p.eolWarnDays = Number(warn);
  }
  const eolFail = out["eol.fail"];
  if (eolFail !== undefined) {
    if (eolFail !== "true" && eolFail !== "false") throw new Error(`.vigilsutra.yml: eol.fail must be true or false`);
    p.eolFail = eolFail === "true";
  }
  for (const severity of ["critical", "high", "medium", "low"] as const) {
    const days = out[`sla.${severity}`];
    if (days === undefined) continue;
    if (typeof days !== "string" || !/^\d{1,4}$/.test(days)) throw new Error(`.vigilsutra.yml: sla.${severity} must be a whole number of days from 0 to 9999`);
    p.sla = { ...p.sla, [severity]: Number(days) };
  }
  const theme = out["report.theme"];
  if (theme !== undefined) {
    if (theme !== "auto" && theme !== "light" && theme !== "dark" && theme !== "mix") throw new Error(`.vigilsutra.yml: report.theme must be auto, light, dark or mix`);
    p.reportTheme = theme;
  }
  if (typeof out.failOn === "string") {
    if (!["critical", "high", "medium", "low", "info"].includes(out.failOn)) throw new Error(`.vigilsutra.yml: invalid failOn`);
    p.failOn = out.failOn as Severity;
  }
  return p;
}

function parseWaiver(item: string): Waiver {
  const parts = item.split("|").map((s) => s.trim());
  if (parts.length < 4 || parts.length > 5) throw new Error(`.vigilsutra.yml: waiver must be ruleId|path[:line]|owner|YYYY-MM-DD[|reason]`);
  const [ruleId, target, owner, until, reason] = parts;
  const at = /^(.*):([1-9]\d*)$/.exec(target);
  const path = at ? at[1] : target;
  if (!/^VS-[A-Z0-9]+-\d{3}$/.test(ruleId)) throw new Error(`.vigilsutra.yml: waiver rule id "${ruleId}" is not a rule id`);
  if (!path || path.startsWith("/") || path.split("/").includes("..")) throw new Error(`.vigilsutra.yml: waiver path must stay inside the project`);
  if (!owner || owner.length > 80) throw new Error(`.vigilsutra.yml: waiver needs an owner`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(until) || Number.isNaN(Date.parse(until + "T00:00:00Z"))) throw new Error(`.vigilsutra.yml: waiver until must be YYYY-MM-DD`);
  return { ruleId, path, owner, until, ...(at ? { line: Number(at[2]) } : {}), ...(reason ? { reason } : {}) };
}

function stripQuotes(s: string): string {
  return /^(['"]).*\1$/.test(s) ? s.slice(1, -1) : s;
}

/**
 * Loads policy. By default the project's own `.vigilsutra.yml` is used, but that file is controlled by
 * whoever owns the project, so a report always states when it changed scope. Use `explicitFile` to
 * apply a policy you trust, or `ignoreProjectPolicy` to ignore the project's file entirely.
 */
export function loadPolicy(root: string, opts: { explicitFile?: string; ignoreProjectPolicy?: boolean } = {}): Policy {
  const file = opts.explicitFile ?? join(root, ".vigilsutra.yml");
  if (opts.ignoreProjectPolicy && !opts.explicitFile) return { ...DEFAULT_POLICY, source: "built-in defaults (project policy ignored)", userIgnores: 0 };
  if (!existsSync(file)) return { ...DEFAULT_POLICY, source: "built-in defaults", userIgnores: 0 };
  const user = parsePolicy(readFileSync(file, "utf8"));
  return {
    ...DEFAULT_POLICY,
    ...user,
    // User ignores extend, never replace, the safe defaults.
    ignore: [...DEFAULT_IGNORE, ...(user.ignore ?? [])],
    waivers: user.waivers ?? [],
    source: opts.explicitFile ? "explicit --policy file" : "project .vigilsutra.yml",
    userIgnores: user.ignore?.length ?? 0
  };
}

export function globToRegExp(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++;
        if (glob[i + 1] === "/") {
          i++;
          re += "(?:.*/)?";
        } else re += ".*";
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  // A pattern without a slash matches the base name at any depth.
  return glob.includes("/") ? new RegExp(`^${re}$`) : new RegExp(`(^|/)${re}$`);
}

/** Exact path, or a glob only when the waiver path contains a wildcard, so a plain name never widens. */
export function waiverCovers(w: Waiver, ruleId: string, path: string, line: number): boolean {
  if (w.ruleId !== ruleId || (w.line !== undefined && w.line !== line)) return false;
  return /[*?]/.test(w.path) ? globToRegExp(w.path).test(path) : w.path === path;
}

export function makeIgnoreMatcher(patterns: string[]): (relPath: string) => boolean {
  const res = patterns.map(globToRegExp);
  return (p) => res.some((r) => r.test(p));
}
