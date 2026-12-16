/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Real-world benchmark runner. Shallow-clones public repos into a temp folder OUTSIDE this
// project and scans them read-only with VigilSutra. Scanned code is never executed.
// Usage: node benchmarks/run.mjs <outDir>
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";

const out = resolve(process.argv[2] ?? "benchmarks/results");
const work = join(tmpdir(), "vigilsutra-bench-027");
mkdirSync(out, { recursive: true });
mkdirSync(work, { recursive: true });
const { audit } = await import(pathToFileURL(resolve("dist/engine.js")).href);
const { repos } = JSON.parse(readFileSync("benchmarks/repos.json", "utf8"));
const toolVersion = JSON.parse(readFileSync("package.json", "utf8")).version;
const summary = [];
const git = (args) => spawnSync("git", ["-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "core.hooksPath=NUL", ...args], { encoding: "utf8" });
for (const r of repos) {
  const dir = join(work, r.name.replace("/", "__"));
  const wanted = typeof r.commit === "string" ? r.commit : "";
  const have = existsSync(join(dir, ".git")) ? git(["-C", dir, "rev-parse", "HEAD"]).stdout.trim() : "";
  if (!have || (wanted && !have.startsWith(wanted))) {
    rmSync(dir, { recursive: true, force: true });
    const init = git(["init", "-q", dir]);
    if (init.status !== 0) { summary.push({ ...r, error: (init.stderr || "git init failed").slice(0, 200) }); console.log("clone failed", r.name); continue; }
    git(["-C", dir, "remote", "add", "origin", `https://github.com/${r.name}.git`]);
    const fetched = git(["-C", dir, "fetch", "--depth", "1", "--quiet", "origin", wanted || "HEAD"]);
    const checked = fetched.status === 0 ? git(["-C", dir, "checkout", "--force", "--quiet", "FETCH_HEAD"]) : fetched;
    if (checked.status !== 0) { summary.push({ ...r, error: (checked.stderr || "fetch failed").slice(0, 200) }); console.log("clone failed", r.name); continue; }
  }
  const sha = git(["-C", dir, "rev-parse", "HEAD"]).stdout.trim();
  const t = performance.now();
  const res = audit({ root: dir, history: false, noIntel: true, ignoreProjectPolicy: true });
  const ms = Math.round(performance.now() - t);
  writeFileSync(join(out, r.name.replace("/", "__") + ".json"), JSON.stringify(res, null, 2));
  summary.push({ ...r, commit: sha, files: res.scope.filesScanned, mib: +(res.scope.bytesScanned / 1048576).toFixed(1), ms, truncated: res.scope.truncated, skippedTooLarge: res.scope.skippedTooLarge, total: res.summary.total, bySeverity: res.summary.bySeverity, detected: res.project.detected });
  console.log(r.name, res.scope.filesScanned, "files", ms, "ms", res.summary.total, "findings");
}
writeFileSync(join(out, "summary.json"), JSON.stringify({ generatedAt: new Date().toISOString(), tool: "vigilsutra", version: toolVersion, flags: "history off, shipped snapshot not required, project policy ignored", repos: summary }, null, 2));
console.log("workdir:", work);
