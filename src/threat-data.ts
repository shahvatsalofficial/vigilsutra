/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { gunzipSync } from "node:zlib";
import type { Bundle } from "./intel.js";
import type { Advisory } from "./advisories.js";

/** Known-exploited and exploit-probability data from an intel bundle. Both are optional files. */
export interface ThreatData {
  kev: Set<string>;
  kevDate?: string;
  epss: Map<string, number>;
  epssDate?: string;
  /** CISA's remediation due date per listed CVE. Absent in bundles built before 0.17.0. */
  due: Map<string, string>;
  ransomware: Set<string>;
  percentile: Map<string, number>;
}

const MAX = 256 * 1024 * 1024;
const CVE = /^CVE-\d{4}-\d{4,}$/;

export function json(bundle: Bundle, name: string): Record<string, unknown> | undefined {
  const raw = bundle.files.get(name) ?? bundle.files.get(`${name}.gz`);
  if (!raw) return undefined;
  const text = raw[0] === 0x1f && raw[1] === 0x8b ? gunzipSync(raw, { maxOutputLength: MAX }) : raw;
  try {
    const parsed: unknown = JSON.parse(text.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

const day = (v: unknown): string | undefined => (typeof v === "string" && /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : undefined);

/** Reads `kev.json` (`{date, cves, due?, ransomware?}`) and `epss.json` (`{date, scores, percentiles?}`). Bad entries are skipped. */
export function threatOf(bundle: Bundle): ThreatData | undefined {
  const kevFile = json(bundle, "kev.json");
  const epssFile = json(bundle, "epss.json");
  if (!kevFile && !epssFile) return undefined;
  const data: ThreatData = { kev: new Set(), epss: new Map(), due: new Map(), ransomware: new Set(), percentile: new Map(), kevDate: day(kevFile?.date), epssDate: day(epssFile?.date) };
  const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((c): c is string => typeof c === "string" && CVE.test(c)) : []);
  const entries = (v: unknown): [string, unknown][] => (v && typeof v === "object" ? Object.entries(v).filter(([cve]) => CVE.test(cve)) : []);
  for (const cve of strings(kevFile?.cves)) data.kev.add(cve);
  for (const cve of strings(kevFile?.ransomware)) if (data.kev.has(cve)) data.ransomware.add(cve);
  for (const [cve, due] of entries(kevFile?.due)) if (data.kev.has(cve) && typeof due === "string" && /^\d{4}-\d{2}-\d{2}$/.test(due)) data.due.set(cve, due);
  const unit = (n: unknown): n is number => typeof n === "number" && n >= 0 && n <= 1;
  for (const [cve, score] of entries(epssFile?.scores)) if (unit(score)) data.epss.set(cve, score);
  for (const [cve, p] of entries(epssFile?.percentiles)) if (unit(p)) data.percentile.set(cve, p);
  return data;
}

/** The CVE names an advisory goes by: its aliases, and its own id when that is a CVE. */
const names = (a: Advisory): string[] => [...(a.aliases ?? []), ...(CVE.test(a.id) ? [a.id] : [])];

export interface Risk {
  exploited: boolean;
  /** The highest score, and the percentile of the CVE that has it. */
  epss?: number;
  percentile?: number;
  /** The earliest remediation due date among the listed CVEs. */
  kevDue?: string;
  ransomware?: boolean;
}

export function threatFor(advisories: Advisory[], data: ThreatData): Risk {
  const risk: Risk = { exploited: false };
  for (const a of advisories) {
    for (const cve of names(a)) {
      if (data.kev.has(cve)) risk.exploited = true;
      if (data.ransomware.has(cve)) risk.ransomware = true;
      const due = data.due.get(cve);
      if (due && (!risk.kevDue || due < risk.kevDue)) risk.kevDue = due;
      const score = data.epss.get(cve);
      if (score !== undefined && (risk.epss === undefined || score > risk.epss)) {
        risk.epss = score;
        risk.percentile = data.percentile.get(cve);
        if (risk.percentile === undefined) delete risk.percentile;
      }
    }
  }
  return risk;
}
