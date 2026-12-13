/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const MAX_ZIP = 200 * 1024 * 1024;

/**
 * Build an advisory snapshot from local OSV zip files, or from one https URL.
 * This module is outside src/ so the audit process stays offline.
 * @param {string} target directory of .zip files, or an https URL of one zip
 * @param {string} outFile
 * @param {string[]} ecosystems empty means keep every ecosystem in the zips
 */
export async function sync(target, outFile, ecosystems = []) {
  const want = new Set(ecosystems.map((e) => String(e).toLowerCase()));
  let dir = target;
  let cleanup;
  if (/^https:\/\//i.test(target)) {
    const res = await fetch(target, { redirect: "error" });
    if (!res.ok) throw new Error(`download failed with status ${res.status}`);
    const len = Number(res.headers.get("content-length") ?? 0);
    if (len > MAX_ZIP) throw new Error("the zip is over 200 MB");
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_ZIP) throw new Error("the zip is over 200 MB");
    cleanup = mkdtempSync(join(tmpdir(), "vs-intel-"));
    writeFileSync(join(cleanup, "download.zip"), buf);
    dir = cleanup;
  }
  try {
    return build(dir, outFile, want);
  } finally {
    if (cleanup) rmSync(cleanup, { recursive: true, force: true });
  }
}

function build(dir, outFile, want) {
  const abs = resolve(dir);
  const zips = readdirSync(abs).filter((n) => n.endsWith(".zip") && !n.includes("..") && !n.includes("/") && !n.includes("\\")).sort();
  if (!zips.length) throw new Error("no .zip files in the directory");
  const script = fileURLToPath(new URL("../scripts/build-advisories.mjs", import.meta.url));
  const r = spawnSync(process.execPath, [script, "--out", outFile, ...zips.map((n) => join(abs, n))], { encoding: "utf8" });
  if (r.status !== 0) throw new Error((r.stderr || "advisory build failed").slice(0, 400));
  const raw = JSON.parse(readFileSync(outFile, "utf8"));
  if (want.size) {
    const packages = {};
    for (const [key, list] of Object.entries(raw.packages ?? {})) {
      if (want.has(String(key).split("\0")[0])) packages[key] = list;
    }
    raw.packages = packages;
    writeFileSync(outFile, JSON.stringify(raw));
  }
  return `${Object.keys(raw.packages ?? {}).length} package names`;
}
