/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { purl } from "./components.js";
import type { Component } from "./components.js";
import { readRegular } from "./read-regular.js";
import { cleanText } from "./safe-text.js";
import type { DependencyInfo, ScanResult } from "./types.js";

/** One statement that a vulnerability does not affect one exact package version. */
export interface NotAffected {
  vulnerability: string;
  purl: string;
  reason: string;
}

const MAX_BYTES = 16 * 1024 * 1024;
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** A purl without qualifiers, compared without regard to how `@` in a scope was written. */
const normal = (p: string): string => p.split(/[?#]/)[0].replace(/^pkg:npm\/@/, "pkg:npm/%40");

export const purlOf = (d: DependencyInfo): string => normal(purl({ ecosystem: d.ecosystem as Component["ecosystem"], name: d.name, version: d.version, path: "" }));

/**
 * `not_affected` and `false_positive` statements from an OpenVEX or CycloneDX VEX file. A statement needs a
 * reason and a product with an exact version; anything else is counted and ignored, never guessed at.
 */
export function readVex(file: string): { statements: NotAffected[]; ignored: number } {
  const raw = readRegular(file, MAX_BYTES);
  if (!raw) throw new Error(`${file}: cannot be read, is not a regular file, or is larger than 16 MB`);
  let data: unknown;
  try {
    data = JSON.parse(raw.toString("utf8").replace(/^\ufeff/, ""));
  } catch {
    throw new Error(`${file}: not JSON`);
  }
  const statements: NotAffected[] = [];
  let ignored = 0;
  const add = (vulnerability: unknown, product: unknown, reason: string): void => {
    if (typeof vulnerability === "string" && vulnerability && typeof product === "string" && /^pkg:[^@]+\/[^/]*@./.test(product.replace(/^pkg:npm\/@/, "pkg:npm/%40")) && reason) statements.push({ vulnerability, purl: normal(product), reason });
    else ignored++;
  };
  if (isObj(data) && data.bomFormat === "CycloneDX") {
    for (const v of list(data.vulnerabilities).filter(isObj)) {
      const analysis = isObj(v.analysis) ? v.analysis : {};
      if (analysis.state !== "not_affected" && analysis.state !== "false_positive") continue;
      for (const a of list(v.affects).filter(isObj)) add(v.id, a.ref, cleanText(analysis.detail ?? analysis.justification, 200));
    }
  } else if (isObj(data) && String(data["@context"] ?? "").includes("openvex")) {
    for (const s of list(data.statements).filter(isObj)) {
      if (s.status !== "not_affected") continue;
      const name = isObj(s.vulnerability) ? (s.vulnerability.name ?? s.vulnerability["@id"]) : s.vulnerability;
      const reason = cleanText(s.impact_statement ?? s.justification, 200);
      for (const p of list(s.products)) add(name, isObj(p) ? (isObj(p.identifiers) && p.identifiers.purl) || p["@id"] : p, reason);
    }
  } else throw new Error(`${file}: not an OpenVEX or CycloneDX VEX document`);
  return { statements, ignored };
}

/**
 * The reason a package finding is not affected, or undefined. Every advisory on the package must be covered,
 * by its id or a CVE alias, and a malicious package is never covered.
 */
export function coveredBy(d: DependencyInfo, statements: NotAffected[]): string | undefined {
  if (d.malicious || !d.advisories.length) return undefined;
  const mine = statements.filter((s) => s.purl === purlOf(d));
  const reasons = new Set<string>();
  for (const advisory of d.advisories) {
    const hit = mine.find((s) => s.vulnerability === advisory.id || advisory.aliases?.includes(s.vulnerability));
    if (!hit) return undefined;
    reasons.add(hit.reason);
  }
  return [...reasons].join("; ");
}

/** An OpenVEX document listing every package finding as under investigation, ready to be edited. */
export function vexSkeleton(report: ScanResult, now: string, author: string): string {
  const statements = report.findings.flatMap((f) => (f.dependency && !f.dependency.malicious ? f.dependency.advisories.map((a) => ({ vulnerability: { name: a.id }, products: [{ "@id": purlOf(f.dependency!) }], status: "under_investigation" })) : []));
  return JSON.stringify({ "@context": "https://openvex.dev/ns/v0.2.0", "@id": `https://openvex.dev/docs/vigilsutra-${now.replace(/\D/g, "").slice(0, 14)}`, author: cleanText(author, 100), timestamp: now, version: 1, statements }, null, 2) + "\n";
}
