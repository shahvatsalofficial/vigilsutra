/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { keyOf, type BriefState } from "./brief.js";
import { PACKAGE_ROOT } from "./adapters.js";
import { readRegular } from "./read-regular.js";
import { cleanText } from "./safe-text.js";
import type { Waiver } from "./policy.js";
import type { Finding, ScanResult, Severity } from "./types.js";

const MAX_BYTES = 100 * 1024 * 1024;
const DAY = 86400000;
const DISCLAIMER = "This is supporting evidence about one scan of one folder. It is not an audit, a certification or a statement of compliance.";
const SUMS = "SHA256SUMS";
const SIGNATURE = "SHA256SUMS.sig";
const PARTS = ["evidence.json", "evidence.md", "results.json"];

export interface Framework {
  name: string;
  controls: { id: string; title: string; categories: string[] }[];
  cannotAssess: string[];
}

export function frameworks(): Record<string, Framework> {
  const raw = readRegular(join(PACKAGE_ROOT, "policies", "controls.json"), 1024 * 1024);
  if (!raw) throw new Error("the control mapping policies/controls.json is missing from this installation");
  return (JSON.parse(raw.toString("utf8")) as { frameworks: Record<string, Framework> }).frameworks;
}

export type Sla = Partial<Record<Severity, number>>;

export interface Overdue {
  ruleId: string;
  path: string;
  severity: Severity;
  firstSeen: string;
  days: number;
  limit: number;
}

/** Findings open longer than the policy allows, by the first-seen dates of a brief history. */
export function overdue(findings: Finding[], history: BriefState, sla: Sla, now: string): Overdue[] {
  return findings.flatMap((f) => {
    const limit = sla[f.severity];
    const first = history.open[keyOf(f)]?.firstSeen;
    const days = first ? Math.floor((Date.parse(now) - Date.parse(first)) / DAY) : NaN;
    return limit !== undefined && days > limit ? [{ ruleId: f.ruleId, path: f.path, severity: f.severity, firstSeen: first!, days, limit }] : [];
  });
}

/** The input a category needs. When it was skipped, the control has no evidence either way. */
const NEEDS: Record<string, string> = { supply: "vulnerability advisories" };

export function buildEvidence(result: ScanResult, framework: string, opts: { sla?: Sla; history?: BriefState; waivers?: Waiver[] } = {}) {
  const all = frameworks();
  const chosen = Object.hasOwn(all, framework) ? all[framework] : undefined;
  if (!chosen) throw new Error(`--framework must be one of ${Object.keys(all).join(", ")}`);
  const today = result.generatedAt.slice(0, 10);
  const controls = chosen.controls.map((c) => {
    const found = result.findings.filter((f) => c.categories.includes(f.category));
    const skipped = c.categories.filter((k) => result.notAssessed.includes(NEEDS[k] ?? "\0"));
    return {
      id: c.id,
      title: c.title,
      categories: c.categories,
      findings: found.length,
      fingerprints: found.slice(0, 200).map((f) => f.fingerprint),
      evidence: result.scope.truncated ? "incomplete scan" : skipped.length ? `not run: ${skipped.join(", ")}` : found.length ? "findings open" : "no findings from the implemented rules"
    };
  });
  const sla = opts.sla && Object.keys(opts.sla).length ? opts.sla : undefined;
  return {
    disclaimer: DISCLAIMER,
    framework: { key: framework, name: chosen.name },
    generatedAt: result.generatedAt,
    tool: result.tool,
    project: result.project.name,
    scope: result.scope,
    intel: result.intel ?? null,
    summary: result.summary,
    controls,
    cannotAssess: chosen.cannotAssess,
    notAssessed: result.notAssessed,
    limitations: result.limitations,
    waivers: (opts.waivers ?? []).map((w) => ({ ...w, expired: w.until < today })),
    waived: result.waived ?? [],
    remediation: opts.history
      ? { historySince: opts.history.history[0]?.date ?? null, open: Object.keys(opts.history.open).length, closed: opts.history.closed.length, sla: sla ?? null, overdue: sla ? overdue(result.findings, opts.history, sla, result.generatedAt) : [] }
      : { historySince: null, sla: sla ?? null, note: "No brief history was given, so ages and time to fix are unknown." }
  };
}

export type Evidence = ReturnType<typeof buildEvidence>;

const cell = (s: string): string => cleanText(s, 200).replace(/[\\|<>`[\]*_@#]/g, "\\$&");

export function evidenceMarkdown(e: Evidence): string {
  const r = e.remediation;
  return [
    `# Evidence: ${cell(e.framework.name)}`,
    "",
    `> ${e.disclaimer}`,
    "",
    `- Project: ${cell(e.project)}`,
    `- Generated: ${e.generatedAt}`,
    `- Tool: ${e.tool.name} ${e.tool.version}, rules ${e.tool.rulesVersion}`,
    `- Advisory data: ${e.intel ? `${e.intel.source}, ${e.intel.generatedAt.slice(0, 10)}` : "none used"}`,
    `- Files read: ${e.scope.filesScanned}${e.scope.truncated ? " (scan incomplete)" : ""}`,
    `- Findings: ${e.summary.total}`,
    "",
    "## Controls this scan can support",
    "",
    "| Control | Subject | Findings | Evidence |",
    "|---|---|---|---|",
    ...e.controls.map((c) => `| ${cell(c.id)} | ${cell(c.title)} | ${c.findings} | ${cell(c.evidence)} |`),
    "",
    "## What this cannot assess",
    "",
    ...e.cannotAssess.map((x) => `- ${cell(x)}`),
    ...e.notAssessed.map((x) => `- Not assessed by this scan: ${cell(x)}`),
    "",
    "## Waivers",
    "",
    ...(e.waivers.length ? ["| Rule | Path | Owner | Until | Reason |", "|---|---|---|---|---|", ...e.waivers.map((w) => `| ${w.ruleId} | ${cell(w.path)} | ${cell(w.owner)} | ${w.until}${w.expired ? " (expired)" : ""} | ${cell(w.reason ?? "none given")} |`)] : ["None."]),
    "",
    "## Time to fix",
    "",
    ...("note" in r
      ? [r.note!]
      : [`History since ${r.historySince ?? "this run"}: ${r.open} open, ${r.closed} gone.`, r.sla ? `${r.overdue!.length} finding(s) are past the time allowed by the policy.` : "The policy sets no time limits (sla.critical, sla.high, ...).", ...(r.overdue ?? []).slice(0, 100).map((o) => `- ${o.severity} ${o.ruleId} ${cell(o.path)}: open ${o.days} days, limit ${o.limit}`)]),
    ""
  ].join("\n");
}

const sha256 = (b: Buffer | string): string => createHash("sha256").update(b).digest("hex");

/** Writes the bundle into a new or empty folder; evidence already written is never overwritten. */
export function writeBundle(dir: string, evidence: Evidence, result: ScanResult, signKeyFile?: string): string[] {
  if (existsSync(dir) && readdirSync(dir).length) throw new Error(`${dir} is not empty; evidence is never overwritten, name another folder with --out`);
  let key: ReturnType<typeof createPrivateKey> | undefined;
  if (signKeyFile) {
    const pem = readRegular(signKeyFile, 64 * 1024);
    try {
      key = createPrivateKey(pem ?? Buffer.alloc(0));
    } catch {
      throw new Error("--sign-key is not a readable unencrypted private key in PEM form");
    }
    if (key.asymmetricKeyType !== "ed25519") throw new Error("--sign-key must be an Ed25519 key");
  }
  const contents: Record<string, string> = {
    "evidence.json": JSON.stringify(evidence, null, 2) + "\n",
    "evidence.md": evidenceMarkdown(evidence),
    "results.json": JSON.stringify(result, null, 2) + "\n"
  };
  const sums = PARTS.map((name) => `${sha256(contents[name])}  ${name}\n`).join("");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const [name, text] of Object.entries(contents)) writeFileSync(join(dir, name), text, { mode: 0o600, flag: "wx" });
  writeFileSync(join(dir, SUMS), sums, { mode: 0o600, flag: "wx" });
  if (key) writeFileSync(join(dir, SIGNATURE), sign(null, Buffer.from(sums), key).toString("base64") + "\n", { mode: 0o600, flag: "wx" });
  return [...PARTS, SUMS, ...(key ? [SIGNATURE] : [])];
}

/** Checks the files against SHA256SUMS and, with a public key, the signature over it. */
export function verifyBundle(dir: string, publicKeyFile?: string): { ok: boolean; signed: boolean; problems: string[] } {
  const sums = readRegular(join(dir, SUMS), 64 * 1024);
  if (!sums) return { ok: false, signed: false, problems: [`no ${SUMS} in ${dir}`] };
  const problems: string[] = [];
  const listed = new Map(sums.toString("utf8").split("\n").flatMap((l) => {
    const m = /^([0-9a-f]{64}) {2}(\S+)$/.exec(l);
    return m ? [[m[2], m[1]] as const] : [];
  }));
  for (const name of PARTS) {
    const data = readRegular(join(dir, name), MAX_BYTES);
    if (!data || listed.get(name) !== sha256(data)) problems.push(`${name} is missing or was changed`);
  }
  for (const name of readdirSync(dir)) if (![...PARTS, SUMS, SIGNATURE].includes(name)) problems.push(`${cleanText(name, 80)} is not part of the bundle`);
  let signed = false;
  if (publicKeyFile) {
    const pem = readRegular(publicKeyFile, 64 * 1024);
    const signature = readRegular(join(dir, SIGNATURE), 4096);
    if (!pem) problems.push("the public key cannot be read");
    else if (!signature) problems.push("the bundle carries no signature");
    else {
      try {
        signed = verify(null, sums, createPublicKey(pem), Buffer.from(signature.toString("utf8").trim(), "base64"));
      } catch {
        signed = false;
      }
      if (!signed) problems.push("the signature does not match this key");
    }
  }
  return { ok: problems.length === 0, signed, problems };
}
