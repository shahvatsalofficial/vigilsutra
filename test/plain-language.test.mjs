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
