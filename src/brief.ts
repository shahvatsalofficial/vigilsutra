/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { existsSync } from "node:fs";
import { readRegular } from "./read-regular.js";
import { cleanText } from "./safe-text.js";
import { SEVERITY_ORDER, type Finding, type ScanResult, type Severity } from "./types.js";
import type { Component } from "./components.js";

const MAX_BYTES = 64 * 1024 * 1024;
const HISTORY = 365;
const CLOSED = 500;
const DAY = 86400000;

export interface Tracked {
  ruleId: string;
  path: string;
  title: string;
  severity: Severity;
  firstSeen: string;
  ids?: string[];
  exploited?: boolean;
  malicious?: boolean;
}

export interface BriefState {
  version: 1;
  updatedAt: string;
  open: Record<string, Tracked>;
  closed: { ruleId: string; severity: Severity; firstSeen: string; closedAt: string }[];
  history: { date: string; open: number; added: number; changed: number; fixed: number }[];
}

export interface Brief {
  first: boolean;
  since?: string;
  added: Tracked[];
  /** Already known, but something about them got worse. */
  changed: (Tracked & { why: string })[];
  fixed: number;
  open: number;
  meanDaysToFix?: number;
  notes: string[];
  state: BriefState;
}

/** A package keeps its identity when an advisory is added, so the new advisory shows as a change. */
export const keyOf = (f: Finding): string => (f.dependency ? `dep:${f.dependency.ecosystem}:${f.dependency.name}@${f.dependency.version}:${f.path}` : f.fingerprint);

export function readState(file: string): BriefState | undefined {
  const raw = readRegular(file, MAX_BYTES);
  // A history that is there but unreadable must not be silently replaced by an empty one.
  if (!raw && existsSync(file)) throw new Error(`${file}: cannot be read, is not a regular file, or is larger than 64 MB`);
  if (!raw) return undefined;
  let data: Partial<BriefState>;
  try {
    data = JSON.parse(raw.toString("utf8")) as Partial<BriefState>;
  } catch {
    throw new Error(`${file}: not a brief history (not JSON); delete it to start again`);
  }
  if (data?.version !== 1 || typeof data.open !== "object" || data.open === null) throw new Error(`${file}: not a brief history; delete it to start again`);
  const usable = (t: Partial<Tracked> | null): boolean => typeof t?.ruleId === "string" && typeof t.path === "string" && typeof t.title === "string" && typeof t.firstSeen === "string" && SEVERITY_ORDER.includes(t.severity as Severity) && (t.ids === undefined || Array.isArray(t.ids));
  if (!Object.values(data.open).every(usable)) throw new Error(`${file}: not a brief history; delete it to start again`);
  return { version: 1, updatedAt: String(data.updatedAt ?? ""), open: data.open, closed: Array.isArray(data.closed) ? data.closed : [], history: Array.isArray(data.history) ? data.history : [] };
}

/** Compares one scan with what was open last time. Nothing here holds an excerpt or a secret value. */
export function makeBrief(result: ScanResult, before: BriefState | undefined, now: string): Brief {
  const open: Record<string, Tracked> = {};
  const added: Tracked[] = [];
  const changed: Brief["changed"] = [];
  for (const f of result.findings) {
    const id = keyOf(f);
    const old = before?.open[id];
    const d = f.dependency;
    const item: Tracked = {
      ruleId: f.ruleId,
      path: f.path,
      title: d ? `${d.name}@${d.version}` : f.title,
      severity: f.severity,
      firstSeen: old?.firstSeen ?? now,
      ...(d ? { ids: d.ids } : {}),
      ...(d?.exploited ? { exploited: true } : {}),
      ...(d?.malicious ? { malicious: true } : {})
    };
    open[id] = item;
    if (!before) continue;
    if (!old) {
      added.push(item);
      continue;
    }
    const fresh = (item.ids ?? []).filter((a) => !(old.ids ?? []).includes(a));
    const why = [
      item.malicious && !old.malicious ? "now reported as malicious" : "",
      item.exploited && !old.exploited ? "now on the known-exploited list" : "",
      fresh.length ? `new advisory ${fresh.slice(0, 5).join(", ")}` : "",
      SEVERITY_ORDER.indexOf(item.severity) > SEVERITY_ORDER.indexOf(old.severity) ? `severity ${old.severity} to ${item.severity}` : ""
    ].filter(Boolean).join("; ");
    if (why) changed.push({ ...item, why });
  }
  const notes: string[] = [];
  const closed = [...(before?.closed ?? [])];
  let fixed = 0;
  const unread = new Set(result.notAssessed);
  const unchecked = (id: string, t: Tracked): boolean => (id.startsWith("dep:") && unread.has("vulnerability advisories")) || (t.path.startsWith("git-history/") && unread.has("git history"));
  let carried = 0;
  for (const [id, item] of Object.entries(before?.open ?? {})) {
    if (open[id]) continue;
    // An unfinished scan may simply not have reached it.
    if (result.scope.truncated) open[id] = item;
    else if (unchecked(id, item)) {
      open[id] = item;
      carried++;
    } else {
      fixed++;
      closed.push({ ruleId: item.ruleId, severity: item.severity, firstSeen: item.firstSeen, closedAt: now });
    }
  }
  if (result.scope.truncated) notes.push("This scan is incomplete, so nothing was counted as fixed.");
  if (carried) notes.push(`${carried} earlier finding(s) were not looked for in this run and stay open.`);
  const kept = closed.slice(-CLOSED);
  const days = kept.map((c) => (Date.parse(c.closedAt) - Date.parse(c.firstSeen)) / DAY).filter((n) => Number.isFinite(n) && n >= 0);
  const count = Object.keys(open).length;
  const state: BriefState = {
    version: 1,
    updatedAt: now,
    open,
    closed: kept,
    history: [...(before?.history ?? []), { date: now.slice(0, 10), open: count, added: added.length, changed: changed.length, fixed }].slice(-HISTORY)
  };
  const order = (a: Tracked, b: Tracked): number => Number(!!(b.malicious || b.exploited)) - Number(!!(a.malicious || a.exploited)) || SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity);
  return { first: !before, ...(before ? { since: before.updatedAt } : {}), added: added.sort(order), changed: changed.sort(order), fixed, open: count, ...(days.length ? { meanDaysToFix: Math.round((days.reduce((a, b) => a + b, 0) / days.length) * 10) / 10 } : {}), notes, state };
}

/** Bulletins whose service is in the inventory. Others are left out. The file is local. */
export function bulletinsFor(services: string[], raw: string): string[] {
  let data: unknown;
  try {
    data = JSON.parse(raw) as unknown;
  } catch {
    return [];
  }
  const items = Array.isArray(data) ? data : data && typeof data === "object" && Array.isArray((data as { items?: unknown }).items) ? (data as { items: unknown[] }).items : [];
  const have = new Set(services.map((s) => s.toLowerCase()).filter(Boolean));
  const lines: string[] = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const service = String((item as { service?: unknown }).service ?? "").toLowerCase();
    if (!have.has(service)) continue;
    const id = cleanText(String((item as { id?: unknown }).id ?? ""), 40);
    const title = cleanText(String((item as { title?: unknown }).title ?? ""), 160);
    if (id && title) lines.push(`Bulletin ${id} applies because ${service} is in the inventory: ${title}`);
  }
  return lines.slice(0, 20);
}

export function briefText(b: Brief, intel?: ScanResult["intel"]): string {
  const line = (t: Tracked & { why?: string }): string => `  ${t.severity.toUpperCase().padEnd(9)}${t.ruleId} ${cleanText(t.title, 120)}  ${cleanText(t.path, 160)}${t.why ? `  (${t.why})` : t.malicious ? "  (malicious)" : t.exploited ? "  (known exploited)" : ""}`;
  const out = [intel ? `Advisory data: ${intel.source}, ${intel.generatedAt.slice(0, 10)}` : "Advisory data: none used"];
  if (b.first) out.push(`First run: ${b.open} open finding(s) recorded. Later runs show only what is new or worse.`);
  else {
    out.push(`Since ${b.since!.slice(0, 10)}: ${b.added.length} new, ${b.changed.length} worse, ${b.fixed} gone, ${b.open} open.`);
    if (b.added.length) out.push("New:", ...b.added.slice(0, 100).map(line));
    if (b.changed.length) out.push("Worse:", ...b.changed.slice(0, 100).map(line));
  }
  if (b.meanDaysToFix !== undefined) out.push(`Mean days from first seen to gone: ${b.meanDaysToFix}`);
  out.push(...b.notes, "");
  return out.join("\n");
}

/** `name` and `version` from a purl of an ecosystem the advisory data covers. */
export function componentFromPurl(purl: string, path: string): Component | undefined {
  const m = /^pkg:(npm|pypi|golang|cargo|composer|gem|maven|nuget)\/([^?#]+)@([^?#@]+)/.exec(purl);
  if (!m) return undefined;
  const ecosystem = m[1] as Component["ecosystem"];
  let name: string;
  let version: string;
  try {
    name = decodeURIComponent(m[2]);
    version = decodeURIComponent(m[3]);
  } catch {
    return undefined;
  }
  if (ecosystem === "maven") name = name.replace("/", ":");
  if (ecosystem === "golang") version = version.replace(/^v/, "");
  return { ecosystem, name, version, path };
}

/** The packages of a CycloneDX SBOM, such as one saved from a deployed build. */
export function componentsFromSbom(file: string, label: string): { components: Component[]; skipped: number } {
  const raw = readRegular(file, MAX_BYTES);
  if (!raw) throw new Error(`${file}: cannot be read, is not a regular file, or is larger than 64 MB`);
  let data: { bomFormat?: unknown; components?: unknown };
  try {
    data = JSON.parse(raw.toString("utf8").replace(/^\ufeff/, "")) as typeof data;
  } catch {
    throw new Error(`${file}: not JSON`);
  }
  if (data?.bomFormat !== "CycloneDX" || !Array.isArray(data.components)) throw new Error(`${file}: not a CycloneDX JSON SBOM with components`);
  const components: Component[] = [];
  let skipped = 0;
  for (const c of data.components as { purl?: unknown; scope?: unknown }[]) {
    const found = typeof c?.purl === "string" ? componentFromPurl(c.purl, label) : undefined;
    if (found) components.push(c.scope === "excluded" ? { ...found, scope: "excluded" } : found);
    else skipped++;
  }
  return { components, skipped };
}
