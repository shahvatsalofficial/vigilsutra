/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import type { Component } from "./components.js";
import { stamp } from "./clock.js";
import type { Severity } from "./types.js";

export interface Advisory {
  id: string;
  introduced: string;
  /** Exclusive. Absent means no fix is recorded. */
  fixed?: string | null;
  /** Inclusive. Set for an exact version or a `last_affected` event. */
  lastAffected?: string | null;
  severity: Severity;
  /** CVE names for the same flaw, used to look up known-exploited and score data. */
  aliases?: string[];
  /** The publisher retracted this advisory. It is kept and shown at low confidence. */
  withdrawn?: boolean;
}

export type AdvisoryDb = Map<string, Advisory[]>;

export function defaultAdvisoryPath(): string {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "advisories");
  const json = join(dir, "db.json");
  return existsSync(json) ? json : join(dir, "db.json.gz");
}

export interface SnapshotInfo {
  generated?: string;
  ecosystems: string[];
  packages: number;
}

const info = new WeakMap<AdvisoryDb, SnapshotInfo>();
export const STALE_DAYS = 30;

/** Date, ecosystems and size of a loaded snapshot, with its age in days at the report time. */
export function snapshotInfo(db: AdvisoryDb): SnapshotInfo & { ageDays?: number } {
  const known = info.get(db) ?? { ecosystems: [], packages: db.size };
  const age = known.generated ? Math.floor((Date.parse(stamp()) - Date.parse(`${known.generated}T00:00:00Z`)) / 86400000) : NaN;
  return { ...known, ...(Number.isFinite(age) ? { ageDays: Math.max(0, age) } : {}) };
}

export function loadAdvisoryDb(file: string): AdvisoryDb {
  let buf = readFileSync(file);
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) buf = gunzipSync(buf);
  const raw = JSON.parse(buf.toString("utf8")) as { generated?: unknown; packages?: Record<string, Advisory[]> };
  const db: AdvisoryDb = new Map();
  for (const [key, list] of Object.entries(raw.packages ?? {})) {
    if (Array.isArray(list)) db.set(key, list);
  }
  info.set(db, {
    generated: typeof raw.generated === "string" && /^\d{4}-\d{2}-\d{2}$/.test(raw.generated) ? raw.generated : undefined,
    ecosystems: [...new Set([...db.keys()].map((k) => k.split("\0")[0]))].sort(),
    packages: db.size
  });
  return db;
}

const cache = new Map<string, AdvisoryDb>();

export function openAdvisoryDb(file = defaultAdvisoryPath()): { db: AdvisoryDb | null; note: string } {
  if (!existsSync(file)) return { db: null, note: `No advisory database at ${file}. Known vulnerabilities were not matched.` };
  const hit = cache.get(file);
  if (hit) return { db: hit, note: advisoryNote(file, hit) };
  try {
    const db = loadAdvisoryDb(file);
    cache.set(file, db);
    return { db, note: advisoryNote(file, db) };
  } catch (e) {
    return { db: null, note: `Advisory database could not be read: ${(e as Error).message}` };
  }
}

function advisoryNote(file: string, db: AdvisoryDb): string {
  const { generated, ageDays, ecosystems } = snapshotInfo(db);
  const age = generated ? ` dated ${generated}${ageDays === undefined ? "" : `, ${ageDays} day(s) old${ageDays > STALE_DAYS ? ": STALE, newer vulnerabilities are missing" : ""}`}` : " with no date";
  return `Advisory database ${basename(file)}${age}, ecosystems ${ecosystems.join(", ") || "none"} (${db.size} package names). Match is name and version against recorded ranges. It is a snapshot, not a live feed.`;
}

export interface AdvisoryMatch {
  component: Component;
  advisory: Advisory;
}

export function matchAdvisories(components: Component[], db: AdvisoryDb): AdvisoryMatch[] {
  const out: AdvisoryMatch[] = [];
  for (const c of components) {
    const list = db.get(`${c.ecosystem}\0${c.name.toLowerCase()}`);
    if (!list) continue;
    for (const advisory of list) {
      if (affected(c.version, advisory, c.ecosystem)) out.push({ component: c, advisory });
    }
  }
  return out;
}

/** Ecosystems that mark releases and pre-releases with words, often after a dot: `1.0.0.rc1`, `4.1.0.Final`. */
const WORDED = new Set(["maven", "gem", "nuget", "composer"]);

/** The form `cmp` reads: release words dropped, a worded pre-release moved behind a hyphen. */
export function normalise(version: string, ecosystem: string): string {
  const v = version.replace(/^v/, "");
  if (!WORDED.has(ecosystem)) return v;
  return v
    .toLowerCase()
    .replace(/[.-](final|release|ga|jre|android)$/, "")
    .replace(/^([0-9.]+?)\.(?=[a-z])/, "$1-");
}

function affected(version: string, advisory: Advisory, ecosystem: string): boolean {
  const v = normalise(version, ecosystem);
  const at = (other: string): number => cmp(v, normalise(other, ecosystem));
  if (at(advisory.introduced) < 0) return false;
  if (advisory.fixed && at(advisory.fixed) >= 0) return false;
  if (advisory.lastAffected && at(advisory.lastAffected) > 0) return false;
  return true;
}

/** Numeric semver compare. A pre-release is less than the same release. Build metadata is ignored. */
export function cmp(a: string, b: string): number {
  const [am, ap] = a.split("+")[0].split("-");
  const [bm, bp] = b.split("+")[0].split("-");
  const as = am.split(".").map((n) => (/^\d+/.exec(n)?.[0] ?? "0"));
  const bs = bm.split(".").map((n) => (/^\d+/.exec(n)?.[0] ?? "0"));
  const n = Math.max(as.length, bs.length);
  for (let i = 0; i < n; i++) {
    const d = Number(as[i] ?? 0) - Number(bs[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  if (ap && !bp) return -1;
  if (!ap && bp) return 1;
  if (ap && bp && ap !== bp) return ap < bp ? -1 : 1;
  return 0;
}
