/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Times one worktree scan of a checked-out repository. Does not clone.
// History is off. The shipped advisory snapshot is used. The project's own policy is not.
// The file cap and time cap below are the benchmark budget, not the product default.
//
//   node benchmarks/perf/run.mjs --root <dir> --id tokio --commit <sha> --out row.json

import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { audit } from "../../dist/engine.js";
import { DEFAULT_POLICY } from "../../dist/policy.js";

const MINUTES = 45;
export const BENCH_POLICY = {
  ...DEFAULT_POLICY,
  maxFiles: 500000,
  timeLimitMs: MINUTES * 60 * 1000
};

export function scanRepo(root) {
  const before = process.memoryUsage().rss;
  const started = performance.now();
  const result = audit({
    root,
    policy: BENCH_POLICY,
    history: false,
    noIntel: true,
    ignoreProjectPolicy: true
  });
  const ms = Math.round(performance.now() - started);
  const rss = process.memoryUsage().rss;
  const maxRssKb = process.resourceUsage?.().maxRSS ?? 0;
  return {
    status: "ok",
    ms,
    filesScanned: result.scope.filesScanned,
    bytesScanned: result.scope.bytesScanned,
    findings: result.findings.length,
    truncated: result.scope.truncated,
    truncatedReason: result.scope.truncatedReason ?? "",
    rssBytes: rss,
    rssDeltaBytes: rss - before,
    maxRssKb
  };
}

function opt(args, name) {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const args = process.argv.slice(2);
  const root = opt(args, "root");
  const id = opt(args, "id");
  if (!root || !id || id.length > 64) {
    console.error("usage: node benchmarks/perf/run.mjs --root <dir> --id <name> [--commit <sha>] [--out file]");
    process.exit(2);
  }
  const row = {
    id,
    commit: opt(args, "commit") ?? "",
    ...scanRepo(root)
  };
  const text = JSON.stringify(row, null, 2) + "\n";
  const out = opt(args, "out");
  if (out) writeFileSync(out, text);
  process.stdout.write(text);
}

export function loadJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}
