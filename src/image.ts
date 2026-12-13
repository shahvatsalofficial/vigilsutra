/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { readArchive, type ArchiveEntry } from "./archive.js";
import { cycloneDx, readComponents, type Component } from "./components.js";
import { audit, type ImportedFinding } from "./engine.js";
import { readRegular } from "./read-regular.js";
import { cleanText } from "./safe-text.js";
import type { ScannedFile, ScanResult } from "./types.js";

const MAX_IMAGE = 1024 * 1024 * 1024;
const MAX_FILE = 8 * 1024 * 1024;
const MAX_TEXT = 1024 * 1024;
const MAX_SCANNED = 20_000;
/** Layers stay in memory while the image is judged, so their unpacked total is bounded. */
const MAX_UNPACKED = 2 * 1024 * 1024 * 1024;
const MANIFESTS = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|requirements\.txt|yarn\.lock|pnpm-lock\.yaml|go\.mod|Cargo\.lock|poetry\.lock|composer\.lock|Gemfile\.lock|Pipfile\.lock|uv\.lock|pom\.xml|gradle\.lockfile|packages\.lock\.json)$/;
/** Files of the distribution and of third-party packages: their example keys are not the user's. */
const NOT_YOURS = /^(usr\/(share|include|lib|lib64|src)\/|var\/lib\/(dpkg|apt|rpm)\/|lib\/(apk|modules|x86_64-linux-gnu|aarch64-linux-gnu)\/)|(^|\/)(node_modules|site-packages|dist-packages)\//;

export interface OsPackage {
  type: "deb" | "apk" | "rpm";
  name: string;
  version: string;
}

/** Installed packages from `var/lib/dpkg/status`. */
export function parseDpkg(text: string): OsPackage[] {
  return text.split(/\r?\n\r?\n/).flatMap((block) => {
    const field = (name: string): string => new RegExp(`^${name}: *(.+)$`, "m").exec(block)?.[1].trim() ?? "";
    const status = field("Status");
    return field("Package") && field("Version") && (!status || / installed$/.test(status)) ? [{ type: "deb" as const, name: field("Package"), version: field("Version") }] : [];
  });
}

/** Installed packages from `lib/apk/db/installed`. */
export function parseApk(text: string): OsPackage[] {
  return text.split(/\r?\n\r?\n/).flatMap((block) => {
    const name = /^P:(.+)$/m.exec(block)?.[1];
    const version = /^V:(.+)$/m.exec(block)?.[1];
    return name && version ? [{ type: "apk" as const, name, version }] : [];
  });
}

/** A text RPM list: `Name`/`Version` blocks, or one `name version` line. Binary databases are left unread. */
export function parseRpm(text: string): OsPackage[] {
  if (!text || text.includes("\0")) return [];
  const named = text.split(/\r?\n\r?\n/).flatMap((block) => {
    const name = /^Name\s*:\s*(\S+)/m.exec(block)?.[1];
    const version = /^Version\s*:\s*(\S+)/m.exec(block)?.[1];
    const release = /^Release\s*:\s*(\S+)/m.exec(block)?.[1];
    return name && version ? [{ type: "rpm" as const, name, version: release ? `${version}-${release}` : version }] : [];
  });
  if (named.length) return named;
  return text.split(/\r?\n/).flatMap((line) => {
    const m = /^([A-Za-z0-9._+-]+)\s+(\d\S+)$/.exec(line.trim());
    return m ? [{ type: "rpm" as const, name: m[1], version: m[2] }] : [];
  });
}

const clean = (path: string): string | undefined => {
  const parts = path.replace(/\\/g, "/").split("/").filter((p) => p && p !== ".");
  return parts.length && !parts.includes("..") ? parts.join("/") : undefined;
};

function textFile(path: string, data: Buffer, note?: string): ScannedFile | undefined {
  if (data.length > MAX_TEXT || data.subarray(0, 8000).includes(0)) return undefined;
  const text = data.toString("utf8");
  const name = basename(path).toLowerCase();
  const dot = name.lastIndexOf(".");
  return { path, name, ext: dot > 0 ? name.slice(dot) : "", text, lines: text.split(/\r\n|\n|\r/), ...(note ? { note } : {}) };
}

interface Kept {
  data: Buffer;
  layer: number;
}

export interface ImageReport {
  result: ScanResult;
  os: { distribution: string; packages: OsPackage[] };
  components: Component[];
  tags: string[];
}

/** Reads a `docker save` (or OCI layout with manifest.json) tar. No daemon is used and nothing in it is run. */
export function scanImage(file: string, opts: { noIntel?: boolean; advisories?: boolean; advisoriesFile?: string } = {}): ImageReport {
  const abs = resolve(file);
  const raw = readRegular(abs, MAX_IMAGE);
  if (!raw) throw new Error("the image file cannot be read, is not a regular file, or is larger than 1 GB");
  const outer = new Map(readArchive(raw, MAX_IMAGE).map((e) => [clean(e.path) ?? "", e]));
  const json = (path: unknown): unknown => {
    const data = typeof path === "string" ? outer.get(clean(path) ?? "")?.data : undefined;
    if (!data) throw new Error("not a `docker save` archive: manifest.json or a file it names is missing");
    try {
      return JSON.parse(data.toString("utf8")) as unknown;
    } catch {
      throw new Error("not a `docker save` archive: a JSON file in it is damaged");
    }
  };
  const manifests = json("manifest.json") as { Config?: unknown; RepoTags?: unknown; Layers?: unknown }[];
  const manifest = Array.isArray(manifests) ? manifests[0] : undefined;
  if (!manifest || !Array.isArray(manifest.Layers)) throw new Error("manifest.json names no layers");
  const config = (json(manifest.Config) as { config?: { User?: unknown; Env?: unknown } }).config ?? {};
  const notes: string[] = [];
  if (manifests.length > 1) notes.push(`The archive holds ${manifests.length} images; only the first was read.`);

  const final = new Map<string, Kept>();
  const secretFiles: { path: string; layer: number; file: ScannedFile }[] = [];
  let truncated = "";
  let unpacked = 0;
  for (const [index, name] of (manifest.Layers as unknown[]).entries()) {
    const layer = index + 1;
    const data = typeof name === "string" ? outer.get(clean(name) ?? "")?.data : undefined;
    if (!data) throw new Error(`layer ${layer} is missing from the archive`);
    let entries: ArchiveEntry[];
    try {
      entries = data.every((b) => b === 0) ? [] : readArchive(data, MAX_FILE);
    } catch (e) {
      truncated = `layer ${layer} could not be read (${(e as Error).message})`;
      continue;
    }
    unpacked += entries.reduce((n, e) => n + e.size, 0);
    if (unpacked > MAX_UNPACKED) {
      truncated = `the layers unpack to more than 2 GB; reading stopped at layer ${layer}`;
      break;
    }
    // Deletions apply to lower layers only, so they are done before this layer's own files.
    for (const entry of entries) {
      const path = clean(entry.path);
      if (!path) continue;
      const base = basename(path);
      if (!base.startsWith(".wh.")) continue;
      const dir = path.slice(0, -base.length);
      const gone = base === ".wh..wh..opq" ? dir : dir + base.slice(4);
      for (const key of final.keys()) if (key === gone || key.startsWith(gone.endsWith("/") || !gone ? gone : `${gone}/`)) final.delete(key);
    }
    for (const entry of entries) {
      const path = clean(entry.path);
      if (!path || basename(path).startsWith(".wh.")) continue;
      if (!entry.data) {
        final.delete(path);
        continue;
      }
      final.set(path, { data: entry.data, layer });
      if (NOT_YOURS.test(path)) continue;
      const scanned = textFile(`layer-${layer}/${path}`, entry.data);
      if (!scanned) continue;
      if (secretFiles.length >= MAX_SCANNED) truncated ||= `only the first ${MAX_SCANNED} files were checked for secrets`;
      else secretFiles.push({ path, layer, file: scanned });
    }
  }
  for (const s of secretFiles) {
    s.file.note = final.get(s.path)?.layer === s.layer ? `In layer ${s.layer} and in the final image.` : `Added in layer ${s.layer} and replaced or deleted later; anyone with the image can still read it.`;
  }

  const read = (path: string): string => final.get(path)?.data.toString("utf8") ?? "";
  const release = read("etc/os-release") || read("usr/lib/os-release");
  const distribution = cleanText(/^PRETTY_NAME="?([^"\n]*)/m.exec(release)?.[1] ?? "unknown", 80);
  const rpm = [...parseRpm(read("var/lib/rpm/manifest")), ...parseRpm(read("var/lib/rpm/Packages"))];
  const os = [...parseDpkg(read("var/lib/dpkg/status")), ...parseApk(read("lib/apk/db/installed")), ...new Map(rpm.map((p) => [p.name, p])).values()];
  if ((final.has("var/lib/rpm/rpmdb.sqlite") || final.has("var/lib/rpm/Packages")) && !os.some((p) => p.type === "rpm")) notes.push("An RPM database is present. A text list at var/lib/rpm/manifest (one name and version per line) is read. The sqlite database is not opened.");

  const components: Component[] = [];
  const manifestFiles: [string, Kept][] = [];
  for (const [path, kept] of final) {
    const npm = /(^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package\.json$/.test(path);
    const python = /(site|dist)-packages\/[^/]+\.dist-info\/METADATA$/.test(path);
    if (npm) {
      try {
        const pkg = JSON.parse(kept.data.toString("utf8")) as { name?: unknown; version?: unknown };
        if (typeof pkg.name === "string" && typeof pkg.version === "string") components.push({ ecosystem: "npm", name: pkg.name, version: pkg.version, path });
      } catch {
        /* not a package manifest */
      }
    } else if (python) {
      const text = kept.data.toString("utf8");
      const name = /^Name: *(\S+)/m.exec(text)?.[1];
      const version = /^Version: *(\S+)/m.exec(text)?.[1];
      if (name && version) components.push({ ecosystem: "pypi", name, version, path });
    } else if (MANIFESTS.test(path) && !/(^|\/)node_modules\//.test(path)) manifestFiles.push([path, kept]);
  }
  if (manifestFiles.length) {
    // The dependency readers work on folders. Each file gets its own numbered one, so image paths are never used on disk.
    const dir = mkdtempSync(join(tmpdir(), "vs-image-"));
    try {
      manifestFiles.slice(0, 500).forEach(([path, kept], i) => {
        mkdirSync(join(dir, `m${i}`));
        writeFileSync(join(dir, `m${i}`, basename(path)), kept.data);
      });
      for (const c of readComponents(dir)) components.push({ ...c, path: manifestFiles[Number(/^m(\d+)\//.exec(c.path)?.[1])]?.[0] ?? c.path });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const unique = [...new Map(components.map((c) => [`${c.ecosystem}\0${c.name}\0${c.version}`, c])).values()];

  const user = typeof config.User === "string" ? config.User.split(":")[0] : "";
  const imported: ImportedFinding[] = user === "" || user === "root" || user === "0"
    ? [{ ruleId: "VS-DOCKER-001", path: "image-config", line: 1, severity: "medium", excerpt: `User: ${cleanText(user, 40) || "(not set)"}`, note: "The image configuration starts the container as root." }]
    : [];
  const env = Array.isArray(config.Env) ? config.Env.filter((x): x is string => typeof x === "string") : [];
  const files = secretFiles.map((s) => s.file);
  const environment = textFile("image-config/environment.ini", Buffer.from(env.join("\n")), "Set in the image configuration; anyone with the image can read it.");
  if (environment && env.length) files.push(environment);

  const osComponents: Component[] = os.map((p) => ({ ecosystem: p.type, name: p.name, version: p.version, path: "image-os" }));
  const result = audit({ root: resolve(abs, ".."), files, secretsOnly: true, components: [...unique, ...osComponents], imported, evidenceOnly: true, history: false, ignoreProjectPolicy: true, noIntel: opts.noIntel, advisories: opts.advisories, advisoriesFile: opts.advisoriesFile });
  result.project = { name: basename(abs), detected: ["container-image"] };
  if (truncated) {
    result.scope.truncated = true;
    result.scope.truncatedReason = truncated;
  }
  result.limitations.unshift(
    `Container image: ${distribution}, ${manifest.Layers.length} layer(s), ${os.length} distribution package(s), ${unique.length} language package(s).`,
    "Distribution packages are compared when the advisory data has rows for apk, deb or rpm.",
    "In layers, files of the distribution and of installed third-party packages are not checked for secrets. Only secret rules read file contents.",
    ...notes
  );
  return { result, os: { distribution, packages: os }, components: unique, tags: Array.isArray(manifest.RepoTags) ? manifest.RepoTags.map((t) => cleanText(t, 200)) : [] };
}

/** CycloneDX with the language packages and the distribution packages. */
export function imageSbom(report: ImageReport, toolVersion: string): string {
  const bom = JSON.parse(cycloneDx(report.components, toolVersion, { name: report.result.project.name })) as { components: unknown[] };
  for (const p of report.os.packages) {
    const namespace = p.type === "apk" ? "alpine" : p.type === "rpm" ? "rpm" : /ubuntu/i.test(report.os.distribution) ? "ubuntu" : "debian";
    const purl = `pkg:${p.type}/${namespace}/${encodeURIComponent(p.name)}@${encodeURIComponent(p.version)}`;
    bom.components.push({ type: "library", "bom-ref": purl, name: p.name, version: p.version, purl });
  }
  return JSON.stringify(bom, null, 2) + "\n";
}
