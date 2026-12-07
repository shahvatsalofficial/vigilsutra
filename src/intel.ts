/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { createHash, createPublicKey, verify } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { stamp } from "./clock.js";
import { readArchive } from "./archive.js";
import { readRegular } from "./read-regular.js";
import { refuseLinks } from "./safe-path.js";
import type { AdvisoryDb } from "./advisories.js";

/** The bundle layout this version reads. A different major number is refused, never guessed at. */
export const INTEL_SCHEMA = 1;
const MAX_BUNDLE = 512 * 1024 * 1024;
const MAX_FILE = 256 * 1024 * 1024;
const DAY = 86400000;

export interface IntelSource {
  name: string;
  version?: string;
  license: string;
  attribution?: string;
}

export interface IntelManifest {
  schema: number;
  generatedAt: string;
  keyId: string;
  sources: IntelSource[];
  files: { path: string; sha256: string; bytes: number }[];
}

export interface TrustedKey {
  id: string;
  publicKey: string;
  notAfter?: string;
}

export interface Bundle {
  manifest: IntelManifest;
  /** Files by their path in the bundle; every one is listed in the manifest and matches its hash. */
  files: Map<string, Buffer>;
}

/** Keys shipped with the package. A bundle signed by any other key is accepted only if the user names that key. */
export function shippedKeys(): TrustedKey[] {
  const file = join(dirname(fileURLToPath(import.meta.url)), "..", "intel", "trusted-keys.json");
  try {
    const keys = (JSON.parse(readFileSync(file, "utf8")) as { keys?: TrustedKey[] }).keys;
    return Array.isArray(keys) ? keys.filter((k) => typeof k?.id === "string" && typeof k.publicKey === "string") : [];
  } catch {
    return [];
  }
}

const localKeysFile = (): string => join(intelDir(), "trusted-keys.json");

/** Keys the user added with `intel trust`. */
export function localKeys(): TrustedKey[] {
  try {
    const keys = (JSON.parse(readFileSync(localKeysFile(), "utf8")) as { keys?: TrustedKey[] }).keys;
    return Array.isArray(keys) ? keys.filter((k) => typeof k?.id === "string" && typeof k.publicKey === "string") : [];
  } catch {
    return [];
  }
}

/** Every key a bundle may be signed with: the shipped ones and the ones the user trusted. */
export const trustedKeys = (): TrustedKey[] => [...shippedKeys(), ...localKeys()];

/** The key id of a PEM public key: the start of the SHA-256 of its DER form. */
export function keyId(pem: string): string {
  return createHash("sha256").update(createPublicKey(pem).export({ type: "spki", format: "der" })).digest("hex").slice(0, 16);
}

const safeName = (path: string): boolean => /^[\w.-]+(?:\/[\w.-]+)*$/.test(path) && !path.split("/").some((p) => p === "." || p === "..");

/**
 * Reads a bundle (a gzipped tar) and refuses it unless the signature, the schema, every file hash and the file list
 * all agree. Nothing is written and nothing is run.
 */
export function readBundle(buffer: Buffer, trusted: TrustedKey[], now = new Date(stamp())): Bundle {
  let entries;
  try {
    entries = readArchive(buffer, MAX_FILE);
  } catch (e) {
    throw new Error(`not an intel bundle: ${(e as Error).message}`);
  }
  const files = new Map<string, Buffer>();
  for (const entry of entries) {
    if (!safeName(entry.path)) throw new Error(`unsafe file name in the bundle: ${entry.path.slice(0, 80)}`);
    if (files.has(entry.path)) throw new Error(`file listed twice in the bundle: ${entry.path}`);
    if (!entry.data) throw new Error(`file too large: ${entry.path}`);
    files.set(entry.path, entry.data);
  }
  const manifestBytes = files.get("manifest.json");
  const signature = files.get("manifest.sig");
  if (!manifestBytes || !signature) throw new Error("the bundle has no manifest or no signature");
  let manifest: IntelManifest;
  try {
    manifest = JSON.parse(manifestBytes.toString("utf8")) as IntelManifest;
  } catch {
    throw new Error("the manifest is not JSON");
  }
  // The signature is checked first: nothing else in the manifest is believed before it passes.
  const key = trusted.find((k) => k.id === manifest?.keyId);
  if (!key) throw new Error(`the bundle is signed with key ${String(manifest?.keyId).slice(0, 32)}, which is not trusted; name it with --public-key if you know it`);
  if (key.notAfter && Date.parse(key.notAfter) < now.getTime()) throw new Error(`key ${key.id} expired on ${key.notAfter}`);
  let valid = false;
  try {
    valid = verify(null, manifestBytes, createPublicKey(key.publicKey), signature);
  } catch {
    valid = false;
  }
  if (!valid) throw new Error("the signature does not match the manifest");
  if (manifest.schema !== INTEL_SCHEMA) throw new Error(`bundle schema ${String(manifest.schema)} is not supported (this version reads ${INTEL_SCHEMA}); upgrade vigilsutra`);
  const made = Date.parse(manifest.generatedAt);
  if (!Number.isFinite(made) || made > now.getTime() + DAY) throw new Error("the bundle date is missing or in the future");
  if (!Array.isArray(manifest.files) || !Array.isArray(manifest.sources)) throw new Error("the manifest lacks its file or source list");
  const listed = new Set<string>();
  for (const item of manifest.files) {
    const data = files.get(item?.path);
    if (!data || typeof item.sha256 !== "string" || item.bytes !== data.length || createHash("sha256").update(data).digest("hex") !== item.sha256.toLowerCase()) {
      throw new Error(`file does not match the manifest: ${String(item?.path).slice(0, 80)}`);
    }
    listed.add(item.path);
  }
  for (const name of files.keys()) if (name !== "manifest.json" && name !== "manifest.sig" && !listed.has(name)) throw new Error(`file not in the manifest: ${name}`);
  return { manifest, files };
}

/** Where installed bundles live. `VIGILSUTRA_INTEL_DIR` overrides it. */
export function intelDir(): string {
  const env = process.env.VIGILSUTRA_INTEL_DIR;
  if (env) return resolve(env);
  if (process.platform === "win32") return join(process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local"), "vigilsutra", "intel");
  return join(process.env.XDG_DATA_HOME ?? join(homedir(), ".local", "share"), "vigilsutra", "intel");
}

/** Trusts one more Ed25519 public key for bundles. Only the user does this, on purpose. */
export function trustKey(pemFile: string): string {
  const pem = readRegular(resolve(pemFile), 64 * 1024)?.toString("utf8");
  if (!pem) throw new Error("the key file could not be read");
  let key;
  try {
    key = createPublicKey(pem);
  } catch {
    throw new Error("the file is not a PEM public key");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error("the key must be an Ed25519 key");
  const id = keyId(pem);
  const keys = localKeys().filter((k) => k.id !== id);
  mkdirSync(intelDir(), { recursive: true, mode: 0o700 });
  const temporary = `${localKeysFile()}.${process.pid}.tmp`;
  try {
    writeFileSync(temporary, JSON.stringify({ keys: [...keys, { id, publicKey: pem }] }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    renameSync(temporary, localKeysFile());
  } finally {
    rmSync(temporary, { force: true });
  }
  return id;
}

export const installedFile = (): string => join(intelDir(), "bundle.tar.gz");

export interface IntelInfo {
  generatedAt: string;
  ageDays: number;
  keyId: string;
  sources: IntelSource[];
  files: number;
  bytes: number;
}

export function describe(bundle: Bundle, now = new Date(stamp())): IntelInfo {
  const m = bundle.manifest;
  return {
    generatedAt: m.generatedAt,
    ageDays: Math.max(0, Math.floor((now.getTime() - Date.parse(m.generatedAt)) / DAY)),
    keyId: m.keyId,
    sources: m.sources,
    files: m.files.length,
    bytes: m.files.reduce((n, f) => n + f.bytes, 0)
  };
}

/** The installed bundle, checked again on every use, or null when none is installed or it no longer verifies. */
export function loadInstalled(trusted: TrustedKey[]): { bundle: Bundle; problem?: undefined } | { bundle?: undefined; problem: string } | null {
  const file = installedFile();
  if (!existsSync(file)) return null;
  const raw = readRegular(file, MAX_BUNDLE);
  if (!raw) return { problem: "the installed intel bundle could not be read" };
  try {
    return { bundle: readBundle(raw, trusted) };
  } catch (e) {
    return { problem: `the installed intel bundle was ignored: ${(e as Error).message}` };
  }
}

/** Checks a bundle file and puts it in the intel folder. An older bundle than the installed one is refused unless allowed. */
export function importBundle(file: string, trusted: TrustedKey[], allowOlder = false): { info: IntelInfo; replaced?: string } {
  const raw = readRegular(resolve(file), MAX_BUNDLE);
  if (!raw) throw new Error("the bundle could not be read, or is over 512 MB");
  const bundle = readBundle(raw, trusted);
  const before = loadInstalled(trusted)?.bundle;
  if (before && !allowOlder && Date.parse(bundle.manifest.generatedAt) < Date.parse(before.manifest.generatedAt)) {
    throw new Error(`this bundle (${bundle.manifest.generatedAt}) is older than the installed one (${before.manifest.generatedAt}); use --allow-older to replace it`);
  }
  const dir = intelDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const target = installedFile();
  refuseLinks(dir, target);
  // Written beside the target and renamed, so a failure never leaves a half bundle behind.
  const temporary = `${target}.${process.pid}.tmp`;
  try {
    writeFileSync(temporary, raw, { mode: 0o600, flag: "wx" });
    renameSync(temporary, target);
  } finally {
    rmSync(temporary, { force: true });
  }
  return { info: describe(bundle), ...(before ? { replaced: before.manifest.generatedAt } : {}) };
}

/** Copies the installed bundle, after checking it again, for a machine with no network. */
export function exportBundle(out: string, trusted: TrustedKey[]): IntelInfo {
  const installed = loadInstalled(trusted);
  if (!installed) throw new Error("no intel bundle is installed; import one first");
  if (!installed.bundle) throw new Error(installed.problem);
  const abs = resolve(out);
  refuseLinks(process.cwd(), abs);
  if (existsSync(abs) && statSync(abs).isDirectory()) throw new Error(`${abs} is a folder`);
  mkdirSync(dirname(abs), { recursive: true });
  copyFileSync(installedFile(), abs);
  try {
    chmodSync(abs, 0o644);
  } catch {
    /* not every file system has modes */
  }
  return describe(installed.bundle);
}

/** Advisory shards (`advisories/<ecosystem>.json` or `.json.gz`) as one lookup table. */
export function advisoriesOf(bundle: Bundle): AdvisoryDb {
  const db: AdvisoryDb = new Map();
  for (const [path, data] of bundle.files) {
    if (!/^advisories\/[\w.-]+\.json(?:\.gz)?$/.test(path)) continue;
    const text = path.endsWith(".gz") ? gunzipSync(data, { maxOutputLength: MAX_FILE }) : data;
    const parsed = JSON.parse(text.toString("utf8")) as { packages?: Record<string, unknown> };
    for (const [key, list] of Object.entries(parsed.packages ?? {})) if (Array.isArray(list)) db.set(key, list as never);
  }
  for (const c of campaignsOf(bundle)) {
    for (const p of c.packages) {
      const key = `${p.ecosystem}\0${p.name.toLowerCase()}`;
      db.set(key, [...(db.get(key) ?? []), ...p.versions.map((v) => ({ id: `CAMPAIGN-${c.id}`, introduced: v, lastAffected: v, severity: "critical" as const }))]);
    }
  }
  return db;
}

export interface Campaign {
  id: string;
  name: string;
  date?: string;
  reference?: string;
  packages: { ecosystem: string; name: string; versions: string[] }[];
  /** File names the campaign drops into a package; compared only with `audit --installed`. */
  files?: string[];
}

/** `campaigns.json`: package versions named in a known attack campaign. Entries without the needed parts are skipped. */
export function campaignsOf(bundle: Bundle): Campaign[] {
  const raw = bundle.files.get("campaigns.json");
  if (!raw) return [];
  let list: unknown;
  try {
    list = (JSON.parse(raw.toString("utf8")) as { campaigns?: unknown }).campaigns;
  } catch {
    return [];
  }
  if (!Array.isArray(list)) return [];
  return (list as Campaign[])
    .filter((c) => typeof c?.id === "string" && /^[\w.-]{1,64}$/.test(c.id) && typeof c.name === "string" && Array.isArray(c.packages))
    .map((c) => ({ ...c, files: Array.isArray(c.files) ? c.files.filter((f) => typeof f === "string" && /^[\w.-]{1,128}$/.test(f)) : [], packages: c.packages.filter((p) => typeof p?.ecosystem === "string" && typeof p.name === "string" && Array.isArray(p.versions) && p.versions.every((v) => typeof v === "string" && /^v?\d/.test(v))) }));
}

/** `72h`, `3d` or `2w` as milliseconds; anything else is refused. */
export function parseAge(value: string): number {
  const m = /^(\d{1,4})([hdw])$/.exec(value);
  if (!m || Number(m[1]) < 1) throw new Error("use a number with h, d or w, such as 72h or 3d");
  return Number(m[1]) * { h: 3600000, d: DAY, w: 7 * DAY }[m[2] as "h" | "d" | "w"];
}
