/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { labelSource, scoreFindings } from "../benchmarks/score.mjs";

test("pins match the published study commits and AI labels are not human", () => {
  const pins = JSON.parse(readFileSync("benchmarks/pins.json", "utf8"));
  const study = readFileSync("docs/assurance/benchmark.md", "utf8");
  assert.deepEqual(pins.repos.map((r) => r.name), ["OWASP/NodeGoat", "juice-shop/juice-shop", "digininja/DVWA"]);
  for (const repo of pins.repos) assert.match(study, new RegExp(`${repo.name} \\| vulnerable-by-design \\| \`${repo.commit}\``));
  const old = JSON.parse(readFileSync("benchmarks/labels-v0.1.0.json", "utf8"));
  assert.equal(labelSource(old).independentHuman, false);
  assert.equal(labelSource({ labelledBy: "Ada Lovelace" }).independentHuman, true);
  assert.equal(labelSource({}).independentHuman, false);
});

test("recall counts missed expected lines, and precision waits for a closed set", () => {
  const expected = [
    { repo: "OWASP/NodeGoat", path: "a.js", line: 1, ruleId: "VS-CODE-001" },
    { repo: "OWASP/NodeGoat", path: "b.js", line: 2, ruleId: "VS-CODE-001" }
  ];
  const actual = [
    { repo: "OWASP/NodeGoat", path: "a.js", line: 1, ruleId: "VS-CODE-001" },
    { repo: "OWASP/NodeGoat", path: "c.js", line: 3, ruleId: "VS-SECRET-001" }
  ];
  const open = scoreFindings(expected, actual);
  assert.equal(open.find((r) => r.ruleId === "VS-CODE-001").recall, 0.5);
  assert.equal(open.find((r) => r.ruleId === "VS-CODE-001").precision, null);
  const closed = scoreFindings(expected, actual, { closed: true });
  assert.equal(closed.find((r) => r.ruleId === "VS-SECRET-001").fp, 1);
  assert.equal(closed.find((r) => r.ruleId === "VS-SECRET-001").precision, 0);
});
