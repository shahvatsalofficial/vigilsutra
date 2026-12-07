/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Finding, ScanResult, Severity } from "../types.js";
import { realPath } from "./paths.js";

const CLIMATE: Record<Severity, string> = { critical: "blocker", high: "critical", medium: "major", low: "minor", info: "info" };
const GITLAB: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

/** Code Climate issues, which GitLab shows as code quality. */
export function toCodeClimate(r: ScanResult): string {
  return JSON.stringify(r.findings.map((f) => ({
    type: "issue",
    check_name: f.ruleId,
    description: `${f.title} (${f.status}, confidence ${f.confidence})`,
    categories: ["Security"],
    severity: CLIMATE[f.severity],
    fingerprint: f.fingerprint,
    location: { path: realPath(f.path).path, lines: { begin: f.startLine } }
  })), null, 2) + "\n";
}

/** A GitLab SAST report. */
export function toGitlab(r: ScanResult): string {
  const analyzer = { id: "vigilsutra", name: "VigilSutra AI", version: r.tool.version, vendor: { name: "VigilSutra" } };
  const time = r.generatedAt.slice(0, 19);
  return JSON.stringify({
    version: "15.0.7",
    scan: { type: "sast", analyzer, scanner: analyzer, status: r.scope.truncated ? "failure" : "success", start_time: time, end_time: time },
    vulnerabilities: r.findings.map((f) => {
      const at = realPath(f.path);
      return {
        id: f.fingerprint,
        category: "sast",
        name: f.title,
        description: at.commit ? `${f.description} Found in Git history, commit ${at.commit}.` : f.description,
        severity: GITLAB[f.severity],
        solution: f.remediation,
        location: { file: at.path, start_line: f.startLine },
        identifiers: [{ type: "vigilsutra_rule_id", name: f.ruleId, value: f.ruleId }]
      };
    })
  }, null, 2) + "\n";
}

const COLUMNS = ["ruleId", "severity", "confidence", "status", "path", "startLine", "title", "excerpt", "fingerprint"] as const;

/** Quotes every cell and defuses text a spreadsheet would run as a formula. File names come from the scanned project. */
const cell = (value: string | number): string => {
  const text = String(value);
  return `"${(/^[=+\-@\t\r]/.test(text) ? "'" + text : text).replace(/"/g, '""')}"`;
};

export function toCsv(r: ScanResult): string {
  return [COLUMNS.join(","), ...r.findings.map((f) => COLUMNS.map((k) => cell(f[k])).join(","))].join("\r\n") + "\r\n";
}

/** XML 1.0 forbids most control characters, even escaped. */
const xml = (s: string): string =>
  s.replace(/[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu, "?").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function toJunit(r: ScanResult): string {
  const test = (f: Finding): string =>
    `  <testcase classname="${xml(f.ruleId)}" name="${xml(`${f.path}:${f.startLine} ${f.title}`)}">\n    <failure type="${f.severity}" message="${xml(f.title)}">${xml(`${f.excerpt}\n${f.remediation}`)}</failure>\n  </testcase>`;
  const cases = r.findings.length ? r.findings.map(test).join("\n") : '  <testcase classname="vigilsutra" name="no findings from the implemented rules"/>';
  return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="vigilsutra" tests="${Math.max(1, r.findings.length)}" failures="${r.findings.length}">\n${cases}\n</testsuite>\n`;
}
