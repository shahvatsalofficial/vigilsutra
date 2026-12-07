/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { readRegular } from "./read-regular.js";
import { SEVERITY_ORDER, type Finding, type ScanResult, type Severity } from "./types.js";

const MAX_REPORT_BYTES = 100 * 1024 * 1024;
/** Rows listed in a comment; the full report holds the rest. */
const COMMENT_ROWS = 20;

/** A JSON report written by VigilSutra, checked enough to be compared. It may come from anywhere. */
export function loadReport(file: string): ScanResult {
  const raw = readRegular(file, MAX_REPORT_BYTES);
  if (!raw) throw new Error(`${file}: cannot be read, is not a regular file, or is larger than 100 MB`);
  let data: unknown;
  try {
    data = JSON.parse(raw.toString("utf8").replace(/^\uFEFF/, ""));
  } catch (e) {
    throw new Error(`${file}: not JSON (${(e as Error).message})`);
  }
  const r = (data ?? {}) as Partial<ScanResult>;
  const usable = (f: Partial<Finding> | null): boolean =>
    typeof f?.fingerprint === "string" &&
    typeof f.ruleId === "string" &&
    typeof f.path === "string" &&
    typeof f.title === "string" &&
    Number.isInteger(f.startLine) &&
    SEVERITY_ORDER.includes(f.severity as Severity);
  if (r.tool?.name !== "vigilsutra" || !Array.isArray(r.findings) || !r.findings.every(usable) || typeof r.scope !== "object" || r.scope === null) {
    throw new Error(`${file}: not a VigilSutra JSON report`);
  }
  return r as ScanResult;
}

export interface Delta {
  added: Finding[];
  fixed: Finding[];
  unchanged: Finding[];
  notes: string[];
}

/** Findings are matched by fingerprint, so a moved file shows as one fixed and one new finding. */
export function diffReports(base: ScanResult, head: ScanResult): Delta {
  const before = new Set(base.findings.map((f) => f.fingerprint));
  const after = new Set(head.findings.map((f) => f.fingerprint));
  const notes: string[] = [];
  if (base.tool.rulesVersion !== head.tool.rulesVersion) {
    notes.push(`The reports use different rules (${base.tool.rulesVersion} and ${head.tool.rulesVersion}), so some differences come from the rules, not the code.`);
  }
  if (head.scope.truncated) notes.push("The new report is incomplete, so a finding listed as fixed may only be unread.");
  if (base.scope.truncated) notes.push("The base report is incomplete, so a finding listed as new may be old.");
  return {
    added: head.findings.filter((f) => !before.has(f.fingerprint)),
    fixed: base.findings.filter((f) => !after.has(f.fingerprint)),
    unchanged: head.findings.filter((f) => before.has(f.fingerprint)),
    notes
  };
}

/** Control and direction characters from a report must not reach a terminal or a comment. */
export const plain = (t: string): string => String(t).replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "?");

export function deltaText(d: Delta): string {
  const line = (label: string, f: Finding): string => `  ${label.padEnd(9)} ${plain(f.severity).padEnd(8)} ${plain(f.ruleId)} ${plain(f.path)}:${f.startLine}  ${plain(f.title)}`;
  return [
    `${d.added.length} new, ${d.fixed.length} no longer detected, ${d.unchanged.length} unchanged.`,
    ...d.added.map((f) => line("NEW", f)),
    ...d.fixed.map((f) => line("gone", f)),
    ...d.notes.map((n) => `Note: ${n}`),
    ""
  ].join("\n");
}

/** Text from a report inside a table cell: no markup, no mention that notifies a person, no issue link. */
const prose = (t: string): string => plain(t).replace(/[\\`*_[\]<>|~]/g, "\\$&").replace(/#/g, "&#35;").replace(/@/g, "&#64;");
/** Code in a table cell. A backslash is shown as a slash, a backtick as a quote and a pipe as a broken bar, so nothing can end the span or the cell. */
export const codeCell = (t: string): string => `\`${plain(t).replace(/[\\`|]/g, (c) => (c === "\\" ? "/" : c === "`" ? "'" : "¦"))}\``;
const code = codeCell;

/**
 * A short comment for a pull or merge request. It holds rule names and places only, never evidence,
 * so no secret can appear. `fixed` is given when two reports were compared.
 */
/** Hidden first line: lets the Action find its own comment again and edit it instead of adding another. */
export const PR_COMMENT_MARKER = "<!-- vigilsutra-pr-comment -->";

export function prComment(findings: Finding[], options: { fixed?: number; reportUrl?: string; notes?: string[] } = {}): string {
  const compared = options.fixed !== undefined;
  const sorted = [...findings].sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity));
  const counts = [...SEVERITY_ORDER]
    .reverse()
    .map((s) => [s, sorted.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n)
    .map(([s, n]) => `${n} ${s}`)
    .join(", ");
  const noun = compared ? "new finding" : "finding";
  const out = [
    PR_COMMENT_MARKER,
    "### VigilSutra",
    "",
    sorted.length ? `**${sorted.length} ${noun}${sorted.length === 1 ? "" : "s"}**: ${counts}.` : `**No ${noun}s** from the implemented rules. This is not proof of security.`
  ];
  if (compared) out.push(`${options.fixed} earlier finding(s) no longer detected.`);
  if (sorted.length) {
    out.push("", "| Severity | Rule | What | Where |", "|---|---|---|---|");
    for (const f of sorted.slice(0, COMMENT_ROWS)) out.push(`| ${f.severity} | ${prose(f.ruleId)} | ${prose(f.title)} | ${code(`${f.path}:${f.startLine}`)} |`);
    if (sorted.length > COMMENT_ROWS) out.push("", `${sorted.length - COMMENT_ROWS} more are in the full report.`);
  }
  for (const note of options.notes ?? []) out.push("", `> ${prose(note)}`);
  if (options.reportUrl) out.push("", `[Full report](${options.reportUrl})`);
  return out.join("\n") + "\n";
}

/** Only a plain https address is put into a comment. */
export function reportUrl(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("--report-url must be an https address");
  }
  if (url.protocol !== "https:" || url.username || url.password) throw new Error("--report-url must be an https address without a user name");
  return url.href.replace(/\(/g, "%28").replace(/\)/g, "%29");
}
