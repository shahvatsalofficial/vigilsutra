/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

const ROOTS = ["src", "scripts", "site", "docs", "test", "benchmarks", "offline", "examples"];
const MARK = "SPDX-License-Identifier: Apache-2.0";

function walk(dir, out) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (name === "dist" || name === "node_modules") continue;
    const st = statSync(path);
    if (st.isDirectory()) walk(path, out);
    else if (/\.(ts|mjs|js)$/.test(name)) out.push(path);
  }
}

test("every source file names the copyright holder and the SPDX license", () => {
  const missing = [];
  for (const root of ROOTS) {
    const files = [];
    walk(root, files);
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      if (!text.includes("Copyright Vatsal Shah and VigilSutra contributors.") || !text.includes(MARK)) missing.push(file);
    }
  }
  assert.equal(missing.join("\n"), "");
});
