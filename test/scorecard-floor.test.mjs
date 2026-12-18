/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { compareFloor, extractResult, loadFloor, round1 } from "../scripts/scorecard-floor.mjs";

test("extracts OpenSSF JSON and SARIF properties.scorecard", () => {
  const json = extractResult({
    date: "2026-12-14T19:33:57Z",
    repo: { name: "github.com/shahvatsalofficial/vigilsutra", commit: "c0f8326" },
    score: 7.2,
    checks: [
      { name: "Pinned-Dependencies", score: 8 },
      { name: "Fuzzing", score: 0 },
      { name: "Branch-Protection", score: -1 }
    ]
  });
  assert.equal(json.score, 7.2);
  assert.equal(json.checks["Pinned-Dependencies"], 8);
  assert.equal(json.checks["Branch-Protection"], -1);
  assert.equal(json.commit, "c0f8326");
  const sarif = extractResult({
    runs: [{
      properties: {
        scorecard: {
          score: 7.2,
          commit: "abc",
          date: "2026-12-14",
          checks: [{ name: "License", score: 10 }]
        }
      },
      results: [{ ruleId: "Token-Permissions", properties: { score: 9 } }]
    }]
  });
  assert.equal(sarif.score, 7.2);
  assert.equal(sarif.checks.License, 10);
  assert.equal(sarif.checks["Token-Permissions"], 9);
});

test("fails a drop, allows an equal score, and notices a rise", () => {
  const floor = { minScore: 7.2, checks: { License: 10, Fuzzing: 0, "Branch-Protection": -1 } };
  const drop = compareFloor(floor, { score: 7.1, checks: { License: 10, Fuzzing: 0, "Branch-Protection": -1 } });
  assert.deepEqual(drop.problems, ["overall 7.1 is below floor 7.2"]);
  const checkDrop = compareFloor(floor, { score: 7.2, checks: { License: 9, Fuzzing: 0, "Branch-Protection": -1 } });
  assert.deepEqual(checkDrop.problems, ["check License 9 is below floor 10"]);
  const same = compareFloor(floor, { score: 7.2, checks: { License: 10, Fuzzing: 0, "Branch-Protection": -1 } });
  assert.equal(same.problems.length, 0);
  assert.equal(same.notices.length, 0);
  const rise = compareFloor(floor, { score: 7.4, checks: { License: 10, Fuzzing: 1, "Branch-Protection": 3 } });
  assert.equal(rise.problems.length, 0);
  assert.ok(rise.notices.some((n) => n.includes("overall 7.4")));
  assert.ok(rise.notices.some((n) => n.includes("Fuzzing")));
  const missing = compareFloor(floor, { score: 7.2, checks: { License: 10 } });
  assert.ok(missing.problems.some((p) => p.includes("Fuzzing missing")));
});

test("committed floor is the 2026-12-14 public result and cannot be lowered in silence", () => {
  const floor = loadFloor();
  assert.equal(round1(floor.minScore), 7.2);
  assert.equal(floor.commit, "c0f83260d605c7daf5356c6438435f0f7371565a");
  assert.equal(floor.date, "2026-12-14T19:33:57Z");
  assert.equal(Object.keys(floor.checks).length, 18);
  assert.equal(floor.checks["Code-Review"], 0);
  assert.equal(floor.checks["CII-Best-Practices"], 2);
  assert.equal(floor.checks["Pinned-Dependencies"], 8);
  assert.equal(floor.checks["Signed-Releases"], 8);
  assert.equal(floor.checks["Token-Permissions"], 9);
  assert.equal(floor.checks["Branch-Protection"], -1);
  assert.equal(floor.checks.Fuzzing, 0);
  assert.equal(floor.checks.Maintained, 0);
  assert.equal(floor.checks.Contributors, 0);
  assert.equal(floor.checks.License, 10);
  assert.equal(floor.checks.SAST, 10);
  assert.match(floor.policy, /Never lower/);
  assert.match(floor.policy, /8 or higher is not required/);
});

test("the example workflow matches the repo workflow pins and the floor command", () => {
  const real = readFileSync(".github/workflows/scorecard.yml", "utf8");
  const example = readFileSync("examples/github-actions/scorecard-floor.yml", "utf8");
  const codeql = real.match(/github\/codeql-action\/upload-sarif@([0-9a-f]{40})/);
  assert.ok(codeql, "scorecard workflow must pin codeql-action/upload-sarif to a 40-char SHA");
  for (const pin of [
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5",
    `github/codeql-action/upload-sarif@${codeql[1]}`,
    "node scripts/scorecard-floor.mjs results.json",
    "results_format: sarif",
    "results_format: json"
  ]) {
    assert.ok(real.includes(pin), `workflow missing ${pin}`);
    assert.ok(example.includes(pin), `example missing ${pin}`);
  }
});

test("the floor script exits 0 on the committed score and 1 on a drop", () => {
  const floor = loadFloor();
  const dir = mkdtempSync(join(tmpdir(), "vs-scorecard-"));
  const ok = join(dir, "ok.json");
  const bad = join(dir, "bad.json");
  const checks = Object.entries(floor.checks).map(([name, score]) => ({ name, score }));
  writeFileSync(ok, JSON.stringify({ score: floor.minScore, date: floor.date, repo: { commit: floor.commit }, checks }));
  writeFileSync(bad, JSON.stringify({ score: 7.1, date: floor.date, repo: { commit: floor.commit }, checks }));
  const pass = spawnSync(process.execPath, ["scripts/scorecard-floor.mjs", ok], { encoding: "utf8" });
  assert.equal(pass.status, 0, pass.stderr);
  assert.match(pass.stdout, /meets floor 7\.2/);
  const fail = spawnSync(process.execPath, ["scripts/scorecard-floor.mjs", bad], { encoding: "utf8" });
  assert.equal(fail.status, 1);
  assert.match(fail.stderr, /overall 7\.1 is below floor 7\.2/);
});
