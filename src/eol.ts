/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Bundle } from "./intel.js";
import type { StackItem } from "./stack.js";
import { json } from "./threat-data.js";

export interface EolRelease {
  name: string;
  codename?: string;
  /** Last day of security support, or true when it ended on a day the source does not give. */
  eol?: string | true;
  /** Last day of active support. */
  eoas?: string;
  latest?: string;
}

export interface EolData {
  date?: string;
  products: Record<string, { label: string; releases: EolRelease[] }>;
}

export interface EolResult {
  item: StackItem;
  state: "eol" | "ending" | "supported" | "unknown";
  cycle?: string;
  eolFrom?: string;
  daysLeft?: number;
  /** Active support is over; only security fixes remain. */
  securityOnly?: boolean;
  latest?: string;
  why?: string;
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const DAY = 86400000;

/** `eol.json` from an intel bundle. Entries without a name or releases are dropped. */
export function eolOf(bundle: Bundle): EolData | undefined {
  const file = json(bundle, "eol.json");
  const products = file?.products;
  if (!products || typeof products !== "object") return undefined;
  const out: EolData = { products: Object.create(null) as EolData["products"], ...(typeof file.date === "string" && DATE.test(file.date) ? { date: file.date } : {}) };
  for (const [slug, p] of Object.entries(products as Record<string, { label?: unknown; releases?: unknown }>)) {
    if (!Array.isArray(p?.releases)) continue;
    const releases = (p.releases as EolRelease[]).filter((r) => typeof r?.name === "string");
    out.products[slug] = { label: typeof p.label === "string" ? p.label : slug, releases };
  }
  return out;
}

/** The release cycle a version belongs to: the longest cycle name it starts with, or its codename. Never a guess. */
function cycleOf(version: string, releases: EolRelease[]): EolRelease | undefined {
  return (
    releases.filter((r) => version === r.name || version.startsWith(`${r.name}.`)).sort((a, b) => b.name.length - a.name.length)[0] ??
    releases.find((r) => r.codename?.toLowerCase().split(" ")[0] === version.toLowerCase())
  );
}

export function assess(items: StackItem[], data: EolData, today: string, warnDays = 90): EolResult[] {
  const now = Date.parse(today.slice(0, 10));
  return items.map((item): EolResult => {
    if (!item.product) return { item, state: "unknown", why: "no lifecycle product is known for it" };
    const product = data.products[item.product];
    if (!product) return { item, state: "unknown", why: `the bundle has no data for ${item.product}` };
    if (/^[<>=~^*]|\s|\|/.test(item.version)) return { item, state: "unknown", why: "the version is a range" };
    // A .NET SDK number such as 8.0.100 starts with its runtime cycle, 8.0 or 8.
    const release = cycleOf(item.version, product.releases);
    if (!release) return { item, state: "unknown", why: `no ${product.label} release cycle matches ${item.version}` };
    const eolFrom = typeof release.eol === "string" && DATE.test(release.eol) ? release.eol : undefined;
    const daysLeft = eolFrom ? Math.round((Date.parse(eolFrom) - now) / DAY) : undefined;
    const ended = release.eol === true || (daysLeft !== undefined && daysLeft <= 0);
    const securityOnly = !ended && typeof release.eoas === "string" && Date.parse(release.eoas) <= now;
    const behind = release.latest && item.version.length > release.name.length && /^\d+(\.\d+)+$/.test(item.version) && item.version !== release.latest && !release.latest.startsWith(`${item.version}.`);
    return {
      item,
      state: ended ? "eol" : daysLeft !== undefined && daysLeft <= warnDays ? "ending" : "supported",
      cycle: release.name,
      ...(eolFrom ? { eolFrom, daysLeft } : {}),
      ...(securityOnly ? { securityOnly } : {}),
      ...(behind ? { latest: release.latest } : {})
    };
  });
}

const icsText = (s: string): string => s.replace(/[\x00-\x1f\x7f]/g, " ").replace(/([\\;,])/g, "\\$1");

/** One all-day calendar entry per product cycle with a known end date. */
export function eolCalendar(results: EolResult[], now: string): string {
  const events = new Map<string, EolResult>();
  for (const r of results) if (r.eolFrom) events.set(`${r.item.product}-${r.cycle}`, r);
  const compact = (s: string): string => s.replace(/[-:]|\.\d+/g, "");
  const lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//vigilsutra//eol//EN"];
  for (const [id, r] of [...events].sort(([a], [b]) => (a < b ? -1 : 1))) {
    lines.push("BEGIN:VEVENT", `UID:${icsText(id)}@vigilsutra`, `DTSTAMP:${compact(now)}`, `DTSTART;VALUE=DATE:${compact(r.eolFrom!)}`, `SUMMARY:${icsText(`End of life: ${r.item.product} ${r.cycle}`)}`, `DESCRIPTION:${icsText(`Used in ${r.item.file}. Source: endoflife.date`)}`, "END:VEVENT");
  }
  return [...lines, "END:VCALENDAR", ""].join("\r\n");
}
