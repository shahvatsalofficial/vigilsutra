/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Theme } from "./rich.js";
import { ALL_RULES } from "../rules/index.js";
import type { Finding, ScanResult, Severity } from "../types.js";
import { toHtml, toMarkdown, htmlEsc } from "./rich.js";
import { toCodeClimate, toCsv, toGitlab, toJunit } from "./tables.js";
import { realPath } from "./paths.js";
import { prComment } from "../delta.js";
import { suppressedOf } from "../suppressed.js";

export { toHtml, toMarkdown, htmlEsc };

export type Format = "text" | "json" | "markdown" | "sarif" | "html" | "csv" | "junit" | "gitlab" | "codeclimate" | "pr-comment";
export const FORMATS: Format[] = ["text", "json", "markdown", "sarif", "html", "csv", "junit", "gitlab", "codeclimate", "pr-comment"];

const SEV: Severity[] = ["critical", "high", "medium", "low", "info"];

export function toJson(r: ScanResult): string {
  return JSON.stringify(r, null, 2) + "\n";
}

export function toText(r: ScanResult, color = false): string {
  const c = (code: string, s: string): string => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  // File names come from the scanned project and are untrusted: neutralize terminal control characters.
  const safe = (t: string): string => t.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "?");
  const paint: Record<Severity, string> = { critical: "1;31", high: "31", medium: "33", low: "36", info: "2" };
  const out: string[] = [];
  out.push(`VigilSutra AI ${r.tool.version} - local read-only audit of "${safe(r.project.name)}"`);
  out.push(`Scanned ${r.scope.filesScanned} files (${r.scope.bytesScanned} bytes). Skipped: ${r.scope.skippedIgnored} ignored, ${r.scope.skippedSymlinks} symlinks, ${r.scope.skippedTooLarge} too large, ${r.scope.skippedBinary} binary.`);
  if (r.project.detected.length) out.push(`Detected: ${r.project.detected.join(", ")}`);
  out.push("");
  if (!r.findings.length) out.push("No findings from the implemented rules. This is not proof of security; see limitations.");
  // Package advisories come last, so they do not bury findings in the project's own files.
  const own = r.findings.filter((f) => !f.dependency);
  const packages = r.findings.length - own.length;
  for (const f of own.concat(r.findings.filter((f) => f.dependency))) {
    if (packages && f === r.findings.find((x) => x.dependency)) out.push("", `Dependencies: ${packages} package(s) with recorded advisories`);
    out.push(`${c(paint[f.severity], f.severity.toUpperCase().padEnd(8))} ${f.ruleId}  ${f.title}`);
    out.push(`         ${safe(f.path)}:${f.startLine}  [${f.status}, confidence ${f.confidence}]`);
    out.push(`         evidence: ${f.excerpt}`);
    out.push(`         why: ${safe(f.description.split(". ")[0].slice(0, 180))}`);
    if (f.note) out.push(`         note: ${safe(f.note)}`);
  }
  for (const w of r.waived ?? []) out.push(`Waived   ${w.ruleId}  ${safe(w.path)}:${w.line}  by ${safe(w.owner)} until ${w.until}${w.reason ? `: ${safe(w.reason)}` : ""}`);
  out.push("");
  out.push(`Summary: ${SEV.map((s) => `${r.summary.bySeverity[s]} ${s}`).join(", ")}${r.summary.baselineSuppressed ? `; ${r.summary.baselineSuppressed} suppressed by baseline` : ""}`);
  out.push("Limits: pattern-based, offline, no taint analysis. Run `vigilsutra explain <RULE-ID>` for fixes.");
  out.push("Suppress one finding: vigilsutra baseline --out .vigilsutra-baseline.json, or a waiver RULE|path|owner|YYYY-MM-DD|why in .vigilsutra.yml.");
  return out.join("\n") + "\n";
}

const level = (s: Severity): "error" | "warning" | "note" => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note");

/** GitHub code scanning ranks alerts by this score. */
const SCORE: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "0.0" };
const RULE_DOCS = "https://github.com/shahvatsalofficial/vigilsutra/blob/main/docs/rules.md#";
/** The anchor GitHub generates for a `### ID: title` heading. */
const anchor = (heading: string): string => heading.toLowerCase().replace(/[^a-z0-9 _-]/g, "").replace(/ /g, "-");

export function toSarif(r: ScanResult): string {
  // Present only when the scan was asked to keep them: some viewers open alerts for suppressed results.
  const suppressed = suppressedOf(r);
  const reasons = new Map(suppressed.map((s) => [s.finding, s.reason]));
  const all = r.findings.concat(suppressed.map((s) => s.finding));
  const used = new Set(all.map((f) => f.ruleId));
  const rules = ALL_RULES.filter((x) => used.has(x.id)).map((x) => ({
    id: x.id,
    name: x.title.replace(/[^A-Za-z0-9]+/g, " ").trim().replace(/ (\w)/g, (_m, ch: string) => ch.toUpperCase()),
    shortDescription: { text: x.title },
    fullDescription: { text: x.description },
    help: { text: `${x.remediation}\nVerify: ${x.verification}` },
    helpUri: RULE_DOCS + anchor(`${x.id}: ${x.title}`),
    defaultConfiguration: { level: level(x.severity) },
    properties: { tags: ["security", x.category, ...(x.cwe ?? [])], precision: x.confidence, "security-severity": SCORE[x.severity] }
  }));
  // Rules from a rules file are not in the built-in list; describe them from their findings.
  for (const f of all) {
    if (rules.some((x) => x.id === f.ruleId)) continue;
    rules.push({
      id: f.ruleId,
      name: f.ruleId,
      shortDescription: { text: f.title },
      fullDescription: { text: f.description },
      help: { text: `${f.remediation}\nVerify: ${f.verification}` },
      helpUri: "https://github.com/shahvatsalofficial/vigilsutra#custom-rules",
      defaultConfiguration: { level: level(f.severity) },
      properties: { tags: ["security", f.category, ...f.cwe], precision: f.confidence, "security-severity": SCORE[f.severity] }
    });
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "VigilSutra AI", version: r.tool.version, informationUri: "https://github.com/shahvatsalofficial/vigilsutra", rules } },
        automationDetails: { id: "vigilsutra/" },
        results: all.map((f: Finding) => {
          const { path, commit } = realPath(f.path);
          const reason = reasons.get(f);
          return {
          ...(reason ? { suppressions: [{ kind: "external", justification: reason }] } : {}),
          ruleId: f.ruleId,
          level: level(f.severity),
          message: { text: `${f.title} in ${path}:${f.startLine}${commit ? `, Git history commit ${commit}` : ""} (${f.status}, confidence ${f.confidence})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: path === "." ? "." : path.split("/").map(encodeURIComponent).join("/"), uriBaseId: "%SRCROOT%" },
                region: { startLine: f.startLine, endLine: f.endLine, snippet: { text: f.excerpt } }
              }
            }
          ],
          partialFingerprints: { "vigilsutra/v1": f.fingerprint },
          properties: { confidence: f.confidence, status: f.status, severity: f.severity, ...(commit ? { historyCommit: commit } : {}) }
          };
        })
      }
    ]
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}

export function render(r: ScanResult, f: Format, color = false, theme?: Theme): string {
  switch (f) {
    case "json":
      return toJson(r);
    case "markdown":
      return toMarkdown(r);
    case "gitlab":
      return toGitlab(r);
    case "pr-comment":
      return prComment(r.findings, { notes: r.scope.truncated ? ["This scan is incomplete."] : [] });
    case "codeclimate":
      return toCodeClimate(r);
    case "csv":
      return toCsv(r);
    case "junit":
      return toJunit(r);
    case "sarif":
      return toSarif(r);
    case "html":
      return toHtml(r, theme);
    default:
      return toText(r, color);
  }
}
