/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// The docs results page and the example workflow must stay true to the committed benchmark data.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const pct = (n) => `${(n * 100).toFixed(1)} %`;

test("the docs results page matches benchmarks/secrets/results.json", () => {
  const data = JSON.parse(read("benchmarks/secrets/results.json"));
  const page = read("site/pages/17-benchmarks.md");
  assert.ok(data.rows.length >= 5, "five tools expected");
  for (const row of data.rows) {
    assert.equal(row.status, "ok", `${row.tool} did not run`);
    const line = page.split("\n").find((l) => l.startsWith(`| ${row.tool} |`));
    assert.ok(line, `${row.tool} is missing from the page`);
    const cells = line.split("|").map((c) => c.trim());
    assert.equal(cells[3], pct(row.recall), `${row.tool} recall`);
    assert.equal(cells[4], pct(row.precision), `${row.tool} precision`);
    assert.equal(cells[5], String(row.tp), `${row.tool} found`);
    assert.equal(cells[6], String(row.fn), `${row.tool} missed`);
    assert.equal(cells[7], String(row.fp), `${row.tool} false alarms`);
  }
  assert.match(page, /A score of zero means that tool's report listed no file/);
  assert.doesNotMatch(page, /https?:\/\//, "the docs site makes no remote links");
});

test("the docs results page matches the perf baseline", () => {
  const base = JSON.parse(read("benchmarks/perf/baseline.json"));
  const page = read("site/pages/17-benchmarks.md");
  const names = { tokio: "tokio", kubernetes: "Kubernetes", vscode: "VS Code" };
  for (const row of base.rows) {
    const line = page.split("\n").find((l) => l.startsWith(`| ${names[row.id]} |`));
    assert.ok(line, `${row.id} is missing from the page`);
    const cells = line.split("|").map((c) => c.trim());
    assert.equal(cells[2], String(row.filesScanned), `${row.id} files`);
    assert.equal(cells[3], `${(row.ms / 1000).toFixed(1)} s`, `${row.id} time`);
    assert.equal(cells[4], String(row.findings), `${row.id} findings`);
  }
});

test("the example workflow names the four scanners and pins every action", () => {
  const text = read("examples/github-actions/secret-benchmark.yml");
  for (const needle of ["Gitleaks v8.30.1", "TruffleHog v3.100.1", "Kingfisher v2.22.0", "detect-secrets 1.5.0", "--no-validate", "--no-update-check"]) {
    assert.ok(text.includes(needle), `example should mention ${needle}`);
  }
  for (const m of text.matchAll(/uses:\s*(\S+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/, `unpinned action ${m[1]}`);
  assert.match(text, /benchmarks\/secrets\/run\.mjs/);
});

test("the scheduled benchmark workflows are pinned and read-only", () => {
  for (const f of [".github/workflows/benchmark-secrets.yml", ".github/workflows/benchmark-perf.yml"]) {
    const text = read(f);
    assert.match(text, /schedule:/, `${f} should run on a schedule`);
    assert.match(text, /contents:\s*read/, `${f} should be read-only`);
    for (const m of text.matchAll(/uses:\s*(\S+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/, `unpinned action ${m[1]} in ${f}`);
  }
});
