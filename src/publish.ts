/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { existsSync, lstatSync, realpathSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { readArchive } from "./archive.js";
import { decodeText } from "./decode.js";
import { audit } from "./engine.js";
import { DEFAULT_POLICY, loadPolicy } from "./policy.js";
import { readRegular } from "./read-regular.js";
import { inventory } from "./scope.js";
import type { Finding, ScannedFile } from "./types.js";

export type Target = "npm" | "docker" | "archive";

export interface PublishProblem {
  path: string;
  why: string;
  /** A blocking problem fails the check; the others are advice. */
  blocking: boolean;
}

export interface PublishResult {
  target: Target;
  files: string[];
  bytes: number;
  problems: PublishProblem[];
  secrets: Finding[];
  notes: string[];
}

const LARGE_FILE = 1024 * 1024;
const LARGE_TOTAL = 20 * 1024 * 1024;

/** Names that should not leave the machine. The first match decides. */
const UNWANTED: [RegExp, string, boolean][] = [
  [/(^|\/)\.env(?!.*[._-](?:example|sample|template)$)([._-].*)?$/i, "environment file", true],
  [/(^|\/)(\.npmrc|\.pypirc|\.netrc|_netrc|\.git-credentials|\.htpasswd)$/i, "file that holds registry or login credentials", true],
  [/(^|\/)(id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|p12|pfx|jks|keystore))$/i, "key or certificate file", true],
  [/(^|\/)\.(aws|ssh|docker|kube)\//, "tool configuration folder with credentials", true],
  [/\.(sqlite3?|db|dump|bak)$/i, "database or backup file", true],
  [/(^|\/)\.git\//, "git history", true],
  [/\.map$/i, "source map, which can publish the original source", true],
  [/\.(log|tsbuildinfo)$/i, "log or build cache", false],
  [/(^|\/)(tests?|__tests__|fixtures?|coverage|\.github)\//i, "test, coverage or CI file", false]
];

function problemsFor(path: string, size: number): PublishProblem[] {
  const found = UNWANTED.find(([re]) => re.test(path));
  return [
    ...(found ? [{ path, why: found[1], blocking: found[2] }] : []),
    ...(size > LARGE_FILE ? [{ path, why: `large file (${(size / LARGE_FILE).toFixed(1)} MB)`, blocking: false }] : [])
  ];
}

interface Rule {
  re: RegExp;
  negate: boolean;
}

/** `**` crosses folders, `*` and `?` stay inside one name; everything else is literal. */
const globBody = (glob: string): string =>
  glob.replace(/\*\*\/|\*\*|\*|\?|[.+^${}()|[\]\\]/g, (t) => (t === "**/" ? "(?:.*/)?" : t === "**" ? ".*" : t === "*" ? "[^/]*" : t === "?" ? "[^/]" : `\\${t}`));

/**
 * Ignore-file lines as matchers, in order. shortcut: character classes and escaped characters are
 * matched literally; use the packer's own list if a project depends on them.
 */
function ignoreRules(text: string, anchored: boolean, base = ""): Rule[] {
  return text.split(/\r?\n/).flatMap((raw) => {
    let line = raw.trim();
    if (!line || line.startsWith("#")) return [];
    const negate = line.startsWith("!");
    if (negate) line = line.slice(1);
    const rooted = anchored || line.startsWith("/") || line.replace(/\/$/, "").includes("/");
    line = line.replace(/^\.?\//, "").replace(/\/$/, "");
    if (!line) return [];
    // A pattern matches the entry itself and everything under it.
    const prefix = base ? `${globBody(base)}/` : "";
    return [{ re: new RegExp(`^${prefix}${rooted ? "" : "(?:.*/)?"}${globBody(line)}(?:/.*)?$`), negate }];
  });
}

const excluded = (path: string, rules: Rule[]): boolean => rules.reduce((out, r) => (r.re.test(path) ? !r.negate : out), false);

const read = (root: string, rel: string): string | undefined => readRegular(join(root, rel), 5 * LARGE_FILE)?.toString("utf8");

/** The files `npm publish` would pack, following the `files` list or the ignore files. */
function npmFiles(root: string, all: string[]): string[] {
  const text = read(root, "package.json");
  if (text === undefined) throw new Error("no package.json here; use --target docker for an image");
  const pkg = JSON.parse(text) as { files?: unknown; main?: unknown; bin?: unknown };
  const clean = (p: string): string => p.replace(/^\.?\//, "");
  const named = [pkg.main, ...(typeof pkg.bin === "string" ? [pkg.bin] : Object.values((pkg.bin ?? {}) as object))].filter((p): p is string => typeof p === "string").map(clean);
  const always = (p: string): boolean => p === "package.json" || /^(readme|licen[cs]e|copying)(\.[^/]*)?$/i.test(p) || named.includes(p);
  const never = ignoreRules(".git\n.svn\n.hg\nCVS\nnode_modules\n.npmrc\n.DS_Store\nnpm-debug.log\n*.orig\n._*\n.*.swp\npackage-lock.json\n/yarn.lock\n/pnpm-lock.yaml\n.npmignore\n.gitignore", false);
  const nested = all
    .filter((p) => /(^|\/)\.npmignore$/.test(p) || /(^|\/)\.gitignore$/.test(p))
    .flatMap((p) => {
      const base = p.split("/").slice(0, -1).join("/");
      // A .npmignore replaces the .gitignore of the same folder.
      if (p.endsWith(".gitignore") && all.includes(base ? `${base}/.npmignore` : ".npmignore")) return [];
      // At the root, a `files` list replaces the ignore files.
      if (!base && Array.isArray(pkg.files)) return [];
      return ignoreRules(read(root, p) ?? "", false, base);
    });
  // `files` is an allow list written as ignore patterns: a match includes, a later `!` removes.
  const listed = Array.isArray(pkg.files) ? ignoreRules(pkg.files.filter((f): f is string => typeof f === "string").join("\n"), true) : undefined;
  return all.filter((p) => {
    if (always(p)) return true;
    if (excluded(p, never) || excluded(p, nested)) return false;
    return listed ? excluded(p, listed) : true;
  });
}

function dockerFiles(root: string, all: string[]): string[] {
  const rules = ignoreRules(read(root, ".dockerignore") ?? "", true);
  return all.filter((p) => !excluded(p, rules));
}

/** Looks only at what would be published or sent to the image build. Nothing is run or packed. */
export function publishCheck(rootInput: string, target: Target): PublishResult {
  const root = realpathSync(rootInput);
  const project = loadPolicy(root);
  // The project's ignore patterns do not apply: a file that is not scanned would still be shipped.
  const ignore = target === "npm" ? ["**/node_modules/**", "**/.git/**"] : [];
  const policy = { ...DEFAULT_POLICY, ignore, maxFileSize: 5 * LARGE_FILE, maxFiles: 100_000, timeLimitMs: project.timeLimitMs, waivers: project.waivers };
  const inv = inventory(root, policy, Date.now() + policy.timeLimitMs, true);
  const all = [...inv.allPaths].sort();
  const files = target === "npm" ? npmFiles(root, all) : dockerFiles(root, all);
  const shipped = new Set(files);

  const problems: PublishProblem[] = [];
  let bytes = 0;
  for (const path of files) {
    const size = lstatSync(join(root, path)).size;
    bytes += size;
    problems.push(...problemsFor(path, size));
  }
  if (bytes > LARGE_TOTAL) problems.push({ path: ".", why: `large package (${(bytes / LARGE_FILE).toFixed(1)} MB)`, blocking: false });

  const result = audit({ root, policy, files: inv.files.filter((f) => shipped.has(f.path)), history: false, advisories: false });
  const notes = ["Binary files are listed but not read for secrets."];
  if (inv.stats.skippedTooLarge) notes.push(`${inv.stats.skippedTooLarge} file(s) over 5 MB were not read for secrets.`);
  if (inv.stats.truncated) throw new Error(`publish check incomplete: ${inv.stats.truncatedReason}`);
  if (inv.stats.skippedSymlinks) notes.push(`${inv.stats.skippedSymlinks} symlink(s) were not followed.`);
  if (target === "docker") notes.push(existsSync(join(root, ".dockerignore")) ? "This is the build context. What reaches the image depends on the COPY lines." : "No .dockerignore: the whole folder is sent to the build.");
  return { target, files, bytes, problems, secrets: result.findings.filter((f) => f.category === "secrets"), notes };
}

/** Checks a built package as it is: an npm tarball, a Python wheel or sdist, or another zip or tar. */
export function archiveCheck(file: string): PublishResult {
  const raw = readRegular(realpathSync(file), 256 * LARGE_FILE);
  if (!raw) throw new Error("the archive could not be read, or is over 256 MB");
  const entries = readArchive(raw, 5 * LARGE_FILE);
  const files: ScannedFile[] = [];
  const problems: PublishProblem[] = [];
  let bytes = 0;
  let unread = 0;
  for (const entry of entries) {
    bytes += entry.size;
    problems.push(...problemsFor(entry.path, entry.size));
    const content = entry.data ? decodeText(entry.data) : null;
    if (!entry.data) unread++;
    if (content === null) continue;
    const name = entry.path.split("/").pop()!.toLowerCase();
    files.push({ path: entry.path, name, ext: extname(name), text: content, lines: content.split(/\r\n|\n|\r/) });
  }
  if (bytes > LARGE_TOTAL) problems.push({ path: ".", why: `large package (${(bytes / LARGE_FILE).toFixed(1)} MB)`, blocking: false });
  const result = audit({ root: dirname(realpathSync(file)), policy: DEFAULT_POLICY, files, history: false, advisories: false });
  const notes = ["Binary files are listed but not read for secrets."];
  if (unread) notes.push(`${unread} file(s) over 5 MB or in an unknown compression were not read for secrets.`);
  return { target: "archive", files: entries.map((e) => e.path).sort(), bytes, problems, secrets: result.findings.filter((f) => f.category === "secrets"), notes };
}

export const publishFails = (r: PublishResult): boolean => r.secrets.length > 0 || r.problems.some((p) => p.blocking);

export function publishText(r: PublishResult): string {
  const safe = (t: string): string => t.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "?");
  const out = [`Publish check (${r.target}): ${r.files.length} file(s), ${(r.bytes / 1024).toFixed(0)} KB would be ${r.target === "npm" ? "published" : r.target === "docker" ? "sent to the build" : "in this archive"}.`];
  for (const p of [...r.problems].sort((a, b) => Number(b.blocking) - Number(a.blocking))) out.push(`${p.blocking ? "BLOCK" : "warn "}  ${safe(p.path)}: ${p.why}`);
  for (const f of r.secrets) out.push(`BLOCK  ${safe(f.path)}:${f.startLine}: ${f.ruleId} ${f.title}`);
  out.push(publishFails(r) ? "Result: do not publish yet." : "Result: nothing blocking found. This is not proof that no secret is shipped.", ...r.notes);
  return out.join("\n") + "\n";
}
