import { gunzipSync } from "node:zlib";
import type { Bundle } from "./intel.js";
import type { Advisory } from "./advisories.js";

/** Known-exploited and exploit-probability data from an intel bundle. Both are optional files. */
export interface ThreatData {
  kev: Set<string>;
  kevDate?: string;
  epss: Map<string, number>;
  epssDate?: string;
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

/** Reads `kev.json` (`{date, cves: [...]}`) and `epss.json` (`{date, scores: {CVE: number}}`). Bad entries are skipped. */
export function threatOf(bundle: Bundle): ThreatData | undefined {
  const kevFile = json(bundle, "kev.json");
  const epssFile = json(bundle, "epss.json");
  if (!kevFile && !epssFile) return undefined;
  const data: ThreatData = { kev: new Set(), epss: new Map(), kevDate: day(kevFile?.date), epssDate: day(epssFile?.date) };
  if (Array.isArray(kevFile?.cves)) for (const c of kevFile.cves) if (typeof c === "string" && CVE.test(c)) data.kev.add(c);
  const scores = epssFile?.scores;
  if (scores && typeof scores === "object") {
    for (const [cve, score] of Object.entries(scores)) if (CVE.test(cve) && typeof score === "number" && score >= 0 && score <= 1) data.epss.set(cve, score);
  }
  return data;
}

/** The CVE names an advisory goes by: its aliases, and its own id when that is a CVE. */
const names = (a: Advisory): string[] => [...(a.aliases ?? []), ...(CVE.test(a.id) ? [a.id] : [])];

export function threatFor(advisories: Advisory[], data: ThreatData): { exploited: boolean; epss?: number } {
  let epss: number | undefined;
  let exploited = false;
  for (const a of advisories) {
    for (const cve of names(a)) {
      if (data.kev.has(cve)) exploited = true;
      const score = data.epss.get(cve);
      if (score !== undefined && (epss === undefined || score > epss)) epss = score;
    }
  }
  return { exploited, ...(epss !== undefined ? { epss } : {}) };
}
