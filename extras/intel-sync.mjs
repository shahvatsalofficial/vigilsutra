/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/**
 * Build an advisory snapshot from OSV zip files already on disk.
 * The GitHub intel workflow does the download. This module does not.
 * @param {string} target directory of .zip files
 * @param {string} outFile
 * @param {string[]} ecosystems empty means keep every ecosystem in the zips
 */
export function sync(target, outFile, ecosystems = []) {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) throw new Error("intel sync reads a directory of zip files you already downloaded. The GitHub intel workflow does the download.");
  const want = new Set(ecosystems.map((e) => String(e).toLowerCase()));
  return build(target, outFile, want);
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
