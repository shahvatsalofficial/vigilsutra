/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// A later run fails when any repo is more than 20% slower than the baseline.
// Equal to 20% still passes. A different platform or host is not compared.

export const LIMIT = 0.2;

export function skipReason(baseline, next) {
  if (baseline?.platform && next?.platform && baseline.platform !== next.platform) return `platform ${baseline.platform} vs ${next.platform}`;
  if (baseline?.host && next?.host && baseline.host !== next.host) return `host ${baseline.host} vs ${next.host}`;
  return "";
}

export function regressions(baseline, next, limit = LIMIT) {
  const problems = [];
  if (!baseline || !Array.isArray(baseline.rows) || !next || !Array.isArray(next.rows)) {
    return ["results are missing rows"];
  }
  const skip = skipReason(baseline, next);
  if (skip) return [];
  for (const row of baseline.rows) {
    const now = next.rows.find((item) => item.id === row.id);
    if (!now || now.status !== "ok" || !Number.isFinite(now.ms) || !Number.isFinite(row.ms) || row.ms <= 0) {
      problems.push(`${row.id} has no comparable timing`);
      continue;
    }
    if (now.ms > row.ms * (1 + limit)) {
      problems.push(`${row.id} took ${now.ms} ms, more than ${limit * 100}% over ${row.ms} ms`);
    }
  }
  return problems;
}

import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [baseFile, nextFile] = process.argv.slice(2);
  const baseline = JSON.parse(readFileSync(baseFile, "utf8"));
  const next = JSON.parse(readFileSync(nextFile, "utf8"));
  const skip = skipReason(baseline, next);
  if (skip) {
    console.log(`not compared: ${skip}`);
    process.exit(0);
  }
  const problems = regressions(baseline, next);
  if (problems.length) {
    for (const line of problems) console.error(line);
    process.exit(1);
  }
  console.log("within 20% of the baseline");
}
