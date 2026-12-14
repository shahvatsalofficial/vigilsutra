#!/usr/bin/env node
/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
// Fail when an OpenSSF Scorecard result is below docs/scorecard-floor.json.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

export function round1(n) {
  return Math.round(Number(n) * 10) / 10;
}

/** @param {unknown} raw */
export function extractResult(raw) {
  if (!raw || typeof raw !== "object") throw new Error("Scorecard result is not an object");
  const obj = /** @type {Record<string, unknown>} */ (raw);
  if (typeof obj.score === "number" && Array.isArray(obj.checks)) {
    const checks = {};
    for (const c of obj.checks) {
      if (!c || typeof c !== "object") continue;
      const row = /** @type {Record<string, unknown>} */ (c);
      const name = String(row.name ?? "");
      if (!name) continue;
      checks[name] = round1(row.score);
    }
    const repo = obj.repo && typeof obj.repo === "object" ? /** @type {Record<string, unknown>} */ (obj.repo) : {};
    return { score: round1(obj.score), checks, commit: String(repo.commit ?? ""), date: String(obj.date ?? "") };
  }
  const runs = Array.isArray(obj.runs) ? obj.runs : [];
  const run = runs[0] && typeof runs[0] === "object" ? /** @type {Record<string, unknown>} */ (runs[0]) : null;
  if (!run) throw new Error("SARIF has no runs[0]");
  const props = run.properties && typeof run.properties === "object" ? /** @type {Record<string, unknown>} */ (run.properties) : {};
  const nested = ["securityScorecard", "scorecard", "https://scorecard.dev", "github.com/ossf/scorecard"]
    .map((k) => props[k])
    .find((v) => v && typeof v === "object");
  const bag = nested && typeof nested === "object" ? /** @type {Record<string, unknown>} */ (nested) : props;
  const checks = {};
  if (Array.isArray(bag.checks)) {
    for (const c of bag.checks) {
      if (!c || typeof c !== "object") continue;
      const row = /** @type {Record<string, unknown>} */ (c);
      const name = String(row.name ?? "");
      if (name) checks[name] = round1(row.score);
    }
  }
  const results = Array.isArray(run.results) ? run.results : [];
  for (const r of results) {
    if (!r || typeof r !== "object") continue;
    const row = /** @type {Record<string, unknown>} */ (r);
    const name = String(row.ruleId ?? "");
    const rp = row.properties && typeof row.properties === "object" ? /** @type {Record<string, unknown>} */ (row.properties) : {};
    const inner = Object.values(rp).find((v) => v && typeof v === "object" && "score" in /** @type {object} */ (v));
    const score = typeof rp.score === "number"
      ? rp.score
      : (inner && typeof inner === "object" ? /** @type {Record<string, unknown>} */ (inner).score : undefined);
    if (name && typeof score === "number" && checks[name] === undefined) checks[name] = round1(score);
  }
  const score = typeof bag.score === "number" ? round1(bag.score) : Number.NaN;
  if (Number.isNaN(score)) {
    throw new Error("Could not read overall Scorecard score. Pass results.json (results_format: json), not SARIF findings.");
  }
  return { score, checks, commit: String(bag.commit ?? ""), date: String(bag.date ?? "") };
}

/**
 * @param {{ minScore: number, checks: Record<string, number> }} floor
 * @param {{ score: number, checks: Record<string, number> }} result
 */
export function compareFloor(floor, result) {
  const problems = [];
  const notices = [];
  if (result.score + 1e-9 < floor.minScore) {
    problems.push(`overall ${result.score} is below floor ${floor.minScore}`);
  } else if (result.score > floor.minScore + 1e-9) {
    notices.push(`overall ${result.score} is above floor ${floor.minScore}; raise minScore in docs/scorecard-floor.json`);
  }
  for (const [name, min] of Object.entries(floor.checks)) {
    if (!(name in result.checks)) {
      problems.push(`check ${name} missing from result (floor ${min})`);
      continue;
    }
    const got = result.checks[name];
    if (got + 1e-9 < min) problems.push(`check ${name} ${got} is below floor ${min}`);
    else if (got > min + 1e-9) notices.push(`check ${name} ${got} is above floor ${min}; raise that floor`);
  }
  return { problems, notices };
}

export function loadFloor(root = ROOT) {
  return JSON.parse(readFileSync(path.join(root, "docs/scorecard-floor.json"), "utf8"));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const file = process.argv[2];
  if (!file) {
    console.error("Usage: node scripts/scorecard-floor.mjs <results.sarif|results.json>");
    process.exit(2);
  }
  const result = extractResult(JSON.parse(readFileSync(file, "utf8")));
  const floor = loadFloor();
  const { problems, notices } = compareFloor(floor, result);
  for (const n of notices) {
    console.log(`notice: ${n}`);
    if (process.env.GITHUB_ACTIONS === "true") console.log(`::notice::${n}`);
  }
  if (problems.length) {
    for (const p of problems) {
      console.error(`fail: ${p}`);
      if (process.env.GITHUB_ACTIONS === "true") console.error(`::error::${p}`);
    }
    console.error(`Scorecard must not drop below ${floor.minScore} (commit ${floor.commit}).`);
    process.exit(1);
  }
  console.log(`Scorecard ${result.score} meets floor ${floor.minScore} (${Object.keys(floor.checks).length} checks).`);
}
