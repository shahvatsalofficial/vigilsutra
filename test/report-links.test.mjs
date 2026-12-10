/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("the HTML report links each built-in rule to its page and nothing else is fetched", () => {
  const r = spawnSync(process.execPath, ["dist/cli.js", "audit", "examples/intentionally-insecure", "--format", "html", "--no-report", "--no-history"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const links = [...r.stdout.matchAll(/href="(https:[^"]+)"/g)].map((m) => m[1]);
  assert.ok(links.length > 0, "no rule page links");
  for (const l of links) assert.match(l, /^https:\/\/github\.com\/shahvatsalofficial\/vigilsutra\/blob\/main\/docs\/rules\.md#vs-[a-z]+-[0-9]+-/);
  assert.doesNotMatch(r.stdout, /<(script|img|link|iframe)[^>]+(src|href)="https?:/i, "the report must not load anything remote");
});
