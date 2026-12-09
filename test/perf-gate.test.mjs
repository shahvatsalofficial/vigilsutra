/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { regressions } from "../benchmarks/perf/gate.mjs";

const base = { platform: "win32", rows: [{ id: "tokio", status: "ok", ms: 1000 }] };

test("20% slower still passes and one millisecond over fails", () => {
  assert.deepEqual(regressions(base, { platform: "win32", rows: [{ id: "tokio", status: "ok", ms: 1200 }] }), []);
  const over = regressions(base, { platform: "win32", rows: [{ id: "tokio", status: "ok", ms: 1201 }] });
  assert.equal(over.length, 1);
  assert.match(over[0], /tokio/);
});

test("a different platform is not treated as a regression", () => {
  assert.deepEqual(regressions(base, { platform: "linux", rows: [{ id: "tokio", status: "ok", ms: 9000 }] }), []);
});

test("a different machine is not treated as a regression", () => {
  const desktop = { platform: "win32", host: "desktop", rows: [{ id: "tokio", status: "ok", ms: 1000 }] };
  assert.deepEqual(regressions(desktop, { platform: "win32", host: "github-windows", rows: [{ id: "tokio", status: "ok", ms: 9000 }] }), []);
});

test("a missing repo fails the gate", () => {
  assert.equal(regressions(base, { platform: "win32", rows: [] }).length, 1);
});

test("the committed baseline matches itself", () => {
  const saved = JSON.parse(readFileSync(new URL("../benchmarks/perf/baseline.json", import.meta.url), "utf8"));
  assert.equal(saved.rows.length, 3);
  assert.deepEqual(regressions(saved, saved), []);
});

test("the GitHub Actions baseline is for github-windows and the workflow gates against it", () => {
  const base = JSON.parse(readFileSync(new URL("../benchmarks/perf/baseline-github-windows.json", import.meta.url), "utf8"));
  assert.equal(base.host, "github-windows");
  assert.deepEqual(regressions(base, base), []);
  assert.deepEqual(base.rows.map((r) => r.id).sort(), ["kubernetes", "tokio", "vscode"]);
  assert.ok(base.rows.every((r) => r.status === "ok" && r.truncated === false && r.ms > 0));
  const workflow = readFileSync(new URL("../.github/workflows/benchmark-perf.yml", import.meta.url), "utf8");
  assert.match(workflow, /gate\.mjs benchmarks\/perf\/baseline-github-windows\.json/);
});