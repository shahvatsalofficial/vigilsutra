/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { lstatSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { decodeText } from "./decode.js";
import { readRegular } from "./read-regular.js";
import type { ScannedFile } from "./types.js";

export interface InstalledPackage {
  /** The package.json of the installed package, with a path relative to the project. */
  manifest: ScannedFile;
  /** Names of the files directly inside the package folder. */
  names: Set<string>;
}

const MAX_PACKAGES = 20000;
const MAX_MANIFEST = 1024 * 1024;

const entries = (dir: string) => {
  try {
    return readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
  } catch {
    return [];
  }
};

/**
 * Packages under the project's node_modules, read only. Links are never followed; a pnpm store is read
 * through its real folders under `.pnpm`.
 * shortcut: only the node_modules at the project root; add workspace folders when a user needs them.
 */
export function installedPackages(root: string, deadline: number): { packages: InstalledPackage[]; truncated: boolean } {
  const packages: InstalledPackage[] = [];
  let truncated = false;
  const isDir = (p: string): boolean => {
    try {
      return lstatSync(p).isDirectory();
    } catch {
      return false;
    }
  };
  const modules = (dir: string, rel: string): void => {
    for (const e of entries(dir)) {
      if (truncated || !e.isDirectory()) continue;
      const at = join(dir, e.name);
      const name = `${rel}/${e.name}`;
      if (e.name === ".pnpm") {
        for (const s of entries(at)) if (s.isDirectory() && isDir(join(at, s.name, "node_modules"))) modules(join(at, s.name, "node_modules"), `${name}/${s.name}/node_modules`);
      } else if (e.name.startsWith("@")) modules(at, name);
      else if (!e.name.startsWith(".")) one(at, name);
    }
  };
  const one = (dir: string, rel: string): void => {
    if (packages.length >= MAX_PACKAGES || Date.now() > deadline) {
      truncated = true;
      return;
    }
    const inside = entries(dir);
    const bytes = inside.some((e) => e.name === "package.json") ? readRegular(join(dir, "package.json"), MAX_MANIFEST) : null;
    const text = bytes ? decodeText(bytes) : null;
    if (text !== null && text !== undefined) {
      packages.push({ manifest: { path: `${rel}/package.json`, name: "package.json", ext: ".json", text, lines: text.split(/\r\n|\n|\r/) }, names: new Set(inside.filter((e) => e.isFile()).map((e) => e.name)) });
    }
    if (isDir(join(dir, "node_modules"))) modules(join(dir, "node_modules"), `${rel}/node_modules`);
  };
  const top = join(root, "node_modules");
  if (isDir(top)) modules(top, "node_modules");
  return { packages, truncated };
}
