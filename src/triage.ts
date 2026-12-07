/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { contentKey, VERSION } from "./engine.js";
import { plain } from "./delta.js";
import { parsePolicy } from "./policy.js";
import { refuseLinks } from "./safe-path.js";
import type { Finding, ScanResult } from "./types.js";

export interface TriageOptions {
  root: string;
  owner: string;
  baselineFile: string;
  policyFile: string;
  days: number;
  input: NodeJS.ReadableStream;
  output: (text: string) => void;
  today?: Date;
}

interface Decisions {
  accepted: Finding[];
  waivers: string[];
  fix: Finding[];
}

/** A waiver line splits on `|`, and `#` after a space starts a comment. */
const field = (text: string): string => plain(text).replace(/[|#"']/g, " ").replace(/\s+/g, " ").trim();
const waivable = (path: string): boolean => path === plain(path) && !/[|]|\s#|^\s|\s$|:\d+$/.test(path);

function until(today: Date, days: number): string {
  return new Date(today.getTime() + days * 86400000).toISOString().slice(0, 10);
}

/** Adds waiver lines to a policy file without rewriting the rest, and refuses a result that does not parse back. */
export function addWaivers(text: string, items: string[]): string {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text === "" ? ["version: 1"] : text.replace(/\r?\n$/, "").split(/\r?\n/);
  const at = lines.findIndex((l) => /^waivers:\s*(?:#.*)?$/.test(l));
  if (at < 0 && lines.some((l) => /^waivers:/.test(l))) throw new Error('the policy file writes "waivers:" on one line; make it a list first');
  const added = items.map((i) => `  - ${i}`);
  if (at < 0) lines.push("waivers:", ...added);
  else lines.splice(at + 1, 0, ...added);
  const next = lines.join(eol) + eol;
  const count = (t: string): number => parsePolicy(t).waivers?.length ?? 0;
  if (count(next) !== count(text) + items.length) throw new Error("the waivers could not be added without changing the policy file; add them by hand");
  return next;
}

function baselineText(file: string, accepted: Finding[], createdAt: string): string {
  const old = existsSync(file) ? ((JSON.parse(readFileSync(file, "utf8")) ?? {}) as { fingerprints?: unknown; entries?: unknown }) : { fingerprints: [], entries: [] };
  if (!Array.isArray(old.fingerprints)) throw new Error("the baseline file has no fingerprints array");
  const fingerprints = [...new Set([...(old.fingerprints as string[]), ...accepted.map((f) => f.fingerprint)])].sort();
  const entries = [
    ...(Array.isArray(old.entries) ? old.entries : []),
    ...accepted.filter((f) => f.path !== "." && !f.path.startsWith("git-history/")).map((f) => ({ path: f.path, key: contentKey(f) }))
  ];
  return JSON.stringify({ tool: "vigilsutra", version: VERSION, createdAt, fingerprints, entries }, null, 2) + "\n";
}

/**
 * Walks the findings, worst first, and records one decision each. Nothing is written until the end, and
 * nothing at all if the input stops before `q` or the last finding.
 */
export async function triage(result: ScanResult, options: TriageOptions): Promise<{ written: string[]; decisions: Decisions }> {
  const { output } = options;
  const owner = field(options.owner);
  if (!owner || owner.length > 80) throw new Error("--owner must be a name of at most 80 characters");
  const today = options.today ?? new Date();
  const lines = createInterface({ input: options.input, terminal: false })[Symbol.asyncIterator]();
  const ask = async (question: string): Promise<string | null> => {
    output(question);
    const next = await lines.next();
    return next.done ? null : String(next.value).trim();
  };
  const decisions: Decisions = { accepted: [], waivers: [], fix: [] };
  const nothing = { written: [], decisions };

  output(`${result.findings.length} finding(s) to review.\n`);
  review: for (const [i, f] of result.findings.entries()) {
    output(`\n[${i + 1}/${result.findings.length}] ${f.severity.toUpperCase()} ${f.ruleId}  ${plain(f.title)}\n  ${plain(f.path)}:${f.startLine}\n  evidence: ${plain(f.excerpt)}\n  fix: ${f.remediation}\n`);
    for (;;) {
      const answer = await ask("[a] accept  [w] waive  [p] false positive  [f] fix now  [s] skip  [q] save and quit: ");
      if (answer === null) return nothing;
      const choice = answer.toLowerCase();
      if (choice === "q") break review;
      if (choice === "s") break;
      if (choice === "f") {
        decisions.fix.push(f);
        break;
      }
      if (choice === "a") {
        decisions.accepted.push(f);
        break;
      }
      if (choice !== "w" && choice !== "p") continue;
      if (!waivable(f.path)) {
        output("This path cannot be written in a waiver. Accept it into the baseline instead.\n");
        continue;
      }
      const reason = await ask("Reason: ");
      if (reason === null) return nothing;
      if (!field(reason)) {
        output("A reason is required.\n");
        continue;
      }
      // A false positive is reviewed again after a year at the latest.
      const usual = choice === "p" ? 365 : options.days;
      const typed = await ask(`Days until it expires [${usual}]: `);
      if (typed === null) return nothing;
      const days = typed === "" ? usual : Number(typed);
      if (!Number.isInteger(days) || days < 1 || days > 365) {
        output("Give a whole number from 1 to 365.\n");
        continue;
      }
      const target = f.path === "." || f.path.startsWith("git-history/") ? f.path : `${f.path}:${f.startLine}`;
      decisions.waivers.push([f.ruleId, target, owner, until(today, days), `${choice === "p" ? "false positive: " : ""}${field(reason)}`].join("|"));
      break;
    }
  }

  // Both files are prepared first, so a problem with one leaves both untouched.
  const planned: [string, string][] = [];
  if (decisions.accepted.length) {
    refuseLinks(options.root, options.baselineFile);
    planned.push([options.baselineFile, baselineText(options.baselineFile, decisions.accepted, result.generatedAt)]);
  }
  if (decisions.waivers.length) {
    refuseLinks(options.root, options.policyFile);
    const before = existsSync(options.policyFile) ? readFileSync(options.policyFile, "utf8") : "";
    planned.push([options.policyFile, addWaivers(before, decisions.waivers)]);
  }
  for (const [file, text] of planned) writeFileSync(file, text);
  output(`\nAccepted ${decisions.accepted.length}, waived ${decisions.waivers.length}, to fix ${decisions.fix.length}.\n`);
  for (const f of decisions.fix) output(`  fix ${f.ruleId} ${plain(f.path)}:${f.startLine}\n`);
  for (const [file] of planned) output(`Wrote ${file}\n`);
  return { written: planned.map(([file]) => file), decisions };
}
