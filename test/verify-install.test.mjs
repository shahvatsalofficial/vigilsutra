/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

const run = (...args) => spawnSync(process.execPath, ["dist/cli.js", "verify-install", ...args], { encoding: "utf8" });
const sha = (b) => createHash("sha256").update(b).digest("hex");

test("verify-install accepts a matching file and refuses a changed or unlisted one", () => {
  const dir = mkdtempSync(join(tmpdir(), "vs-vi-"));
  try {
    writeFileSync(join(dir, "pkg.tgz"), "hello");
    writeFileSync(join(dir, "SHA256SUMS"), `${sha("hello")}  pkg.tgz\r\n${sha("x")} *other.tgz\n`);
    const ok = run(join(dir, "pkg.tgz"));
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /SHA-256 matches/);
    assert.match(ok.stdout, /gh attestation verify/);
    writeFileSync(join(dir, "pkg.tgz"), "tampered");
    const bad = run(join(dir, "pkg.tgz"));
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /checksum mismatch/);
    writeFileSync(join(dir, "new.tgz"), "x");
    const unlisted = run(join(dir, "new.tgz"));
    assert.equal(unlisted.status, 1);
    assert.match(unlisted.stderr, /not listed/);
    assert.equal(run(join(dir, "missing.tgz")).status, 2);
    assert.equal(run().status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
