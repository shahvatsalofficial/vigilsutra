/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { FAQ, files, problems } from "../docs/gen-plain.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

test("plain-language answers stay short and the generated files match", () => {
  assert.equal(problems().join("\n"), "");
  assert.ok(FAQ.length >= 25);
  for (const [rel, next] of files()) {
    assert.equal(readFileSync(join(ROOT, rel), "utf8"), next, rel);
  }
});

test("README stays short, its images have alt text, and its relative links resolve", async () => {
  const { existsSync } = await import("node:fs");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  assert.ok(readme.split("\n").length <= 260, "README is over 260 lines; move detail to docs/reference.md");
  for (const m of readme.matchAll(/!\[([^\]]*)\]\(/g)) assert.ok(m[1].trim(), "image without alt text");
  for (const m of readme.matchAll(/\]\(([^)\s]+)\)/g)) {
    const target = m[1].split("#")[0];
    if (!target || /^(https?:|mailto:)/.test(target)) continue;
    assert.ok(existsSync(join(ROOT, target)), `README links to a missing file: ${target}`);
  }
  assert.match(readme, /npx vigilsutra audit \./, "README must show the first command");
});
