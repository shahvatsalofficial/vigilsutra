/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { audit } from "../dist/engine.js";
import { packageMatches } from "../dist/dependency-findings.js";
import { readComponents } from "../dist/components.js";
import { matchAdvisories } from "../dist/advisories.js";
import { bulletinsFor } from "../dist/brief.js";
import { ingest, mergeScan } from "../dist/ingest.js";
import { pwned } from "../dist/pwned.js";
import { bodyOf } from "../extras/notify.mjs";
import { plan, run } from "../extras/watch-org.mjs";
import { stamp } from "../dist/clock.js";

const CLI = resolve("dist/cli.js");

function project(files) {
  const root = join(mkdtempSync(join(tmpdir(), "vs-epic-")), "proj");
  mkdirSync(root, { recursive: true });
  for (const [p, c] of Object.entries(files)) {
    const abs = join(root, p);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, c);
  }
  return root;
}

const ids = (root, extra = {}) => audit({ root, history: false, advisories: false, ignoreProjectPolicy: true, ...extra }).findings.map((f) => f.ruleId);

test("new cloud and secret rules have a bad line and a safe line", () => {
  const bad = {
    "snap.tf": 'resource "aws_ebs_snapshot" "s" {\n  public = true\n}\n',
    "bucket.tf": 'resource "aws_s3_bucket_versioning" "b" {\n  mfa_delete = "Disabled"\n}\n',
    "run.tf": 'resource "google_service_account" "a" {\n  email = "123-compute@developer.gserviceaccount.com"\n}\n',
    "cf.tf": 'resource "cloudflare_ruleset" "r" {\n  action = "allow"\n  expression = "0.0.0.0/0"\n}\n',
    "key.env": "CLOUDFLARE_API_TOKEN=Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk1Ll2Mm3N\nSUPABASE=sb_secret_Aa1Bb2Cc3Dd4Ee5Ff6Gg\n"
  };
  const good = {
    "snap.tf": 'resource "aws_ebs_snapshot" "s" {\n  public = false\n}\n',
    "bucket.tf": 'resource "aws_s3_bucket_versioning" "b" {\n  mfa_delete = "Enabled"\n}\n',
    "run.tf": 'resource "google_service_account" "a" {\n  email = "app@project.iam.gserviceaccount.com"\n}\n',
    "cf.tf": 'resource "cloudflare_ruleset" "r" {\n  action = "block"\n  expression = "ip.src in {10.0.0.0/8}"\n}\n',
    "key.env": "CLOUDFLARE_API_TOKEN=${CF_TOKEN}\nSUPABASE=${SUPABASE_SECRET}\n"
  };
  const found = ids(project(bad));
  for (const rule of ["VS-IAC-014", "VS-IAC-015", "VS-IAC-016", "VS-IAC-017", "VS-SECRET-028", "VS-SECRET-029"]) assert.ok(found.includes(rule), rule);
  const clean = ids(project(good));
  for (const rule of ["VS-IAC-014", "VS-IAC-015", "VS-IAC-016", "VS-IAC-017", "VS-SECRET-028", "VS-SECRET-029"]) assert.ok(!clean.includes(rule), rule);
});

test("a young release is flagged from a local publish-times file, an old one is not", () => {
  const now = Date.parse(stamp());
  const root = project({
    ".vigilsutra.yml": "supply.minReleaseAgeHours: 48\n",
    "package-lock.json": JSON.stringify({ packages: { "node_modules/left-pad": { version: "1.2.3" }, "node_modules/old": { version: "1.0.0" } } }),
    ".vigilsutra/publish-times.json": JSON.stringify({
      "npm|left-pad|1.2.3": new Date(now - 3600000).toISOString(),
      "npm|old|1.0.0": new Date(now - 100 * 86400000).toISOString()
    })
  });
  const hits = audit({ root, history: false, advisories: false }).findings.filter((f) => f.ruleId === "VS-SUPPLY-008");
  assert.deepEqual(hits.map((f) => f.excerpt), ["left-pad@1.2.3"]);
});

test("an obfuscated installed index is flagged and a normal one is not", () => {
  const blob = Array.from({ length: 1800 }, (_, i) => "$@"[i % 2]).join("");
  const root = project({
    "node_modules/evil/package.json": '{"name":"evil","version":"1.0.0"}',
    "node_modules/evil/index.js": blob,
    "node_modules/ok/package.json": '{"name":"ok","version":"1.0.0"}',
    "node_modules/ok/index.js": "module.exports = 1;\n"
  });
  const hits = audit({ root, history: false, advisories: false, installed: true }).findings.filter((f) => f.ruleId === "VS-SUPPLY-007");
  assert.deepEqual(hits.map((f) => f.path), ["node_modules/evil/index.js"]);
  assert.doesNotMatch(JSON.stringify(hits), /\$@/);
});

test("a withdrawn malicious advisory is info and not marked malicious", () => {
  const component = { ecosystem: "npm", name: "left-pad", version: "1.0.0", path: "package-lock.json" };
  const live = packageMatches([component], new Map([["npm\0left-pad", [{ id: "MAL-1", introduced: "0", severity: "critical" }]]]));
  const dead = packageMatches([component], new Map([["npm\0left-pad", [{ id: "MAL-1", introduced: "0", severity: "critical", withdrawn: true }]]]));
  assert.equal(live[0].info.malicious, true);
  assert.equal(live[0].severity, "critical");
  assert.equal(dead[0].info.withdrawn, true);
  assert.equal(dead[0].info.malicious, undefined);
  assert.equal(dead[0].severity, "info");
});

test("maven, nuget and gem fixtures match, and a NodeGoat-shaped lockfile matches lodash", () => {
  const root = project({
    "pom.xml": "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.2.0</version></dependency></dependencies></project>",
    "packages.lock.json": JSON.stringify({ dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", resolved: "12.0.3" } } } }),
    "Gemfile.lock": "GEM\n  specs:\n    rake (13.0.1)\n"
  });
  const got = readComponents(root);
  const db = new Map([
    ["maven\0org.example:demo", [{ id: "MAVEN-1", introduced: "0", fixed: "2.0.0", severity: "high" }]],
    ["nuget\0newtonsoft.json", [{ id: "NUGET-1", introduced: "0", fixed: "13.0.0", severity: "high" }]],
    ["gem\0rake", [{ id: "GEM-1", introduced: "0", fixed: "13.1.0", severity: "medium" }]]
  ]);
  const names = matchAdvisories(got, db).map((m) => m.advisory.id).sort();
  assert.deepEqual(names, ["GEM-1", "MAVEN-1", "NUGET-1"]);
  // Not a clone of the NodeGoat repository, and not a recall number. The version is one the shipped snapshot already matches.
  const goat = project({ "package-lock.json": JSON.stringify({ name: "nodegoat-shaped", lockfileVersion: 3, packages: { "": { name: "nodegoat-shaped" }, "node_modules/lodash": { version: "4.17.15" } } }) });
  assert.ok(audit({ root: goat, history: false }).findings.some((f) => f.dependency?.name === "lodash"));
});

test("a bulletin is kept only when the service is in the inventory", () => {
  const raw = JSON.stringify({ items: [{ service: "postgres", id: "B-1", title: "patch the server" }, { service: "gke", id: "B-2", title: "not here" }] });
  assert.deepEqual(bulletinsFor(["postgres"], raw), ["Bulletin B-1 applies because postgres is in the inventory: patch the server"]);
  assert.deepEqual(bulletinsFor(["nodejs"], raw), []);
});

test("scoutsuite and steampipe rows are read, and duplicates are dropped", () => {
  const dir = project({
    "scout.json": JSON.stringify({ services: { ec2: { findings: { open: { description: "open port", level: "danger", flagged_items: [1], items: [1] }, open2: { description: "open port", level: "danger", flagged_items: [1], items: [1] } } } } }),
    "steam.json": JSON.stringify([{ control_id: "c1", status: "alarm", severity: "high", reason: "open", resource: "i-1" }, { control_id: "c1", status: "alarm", severity: "high", reason: "open", resource: "i-1" }, { control_id: "c2", status: "ok", reason: "fine", resource: "i-2" }])
  });
  const scout = ingest(join(dir, "scout.json"), "scoutsuite");
  assert.equal(scout.findings.length, 2);
  const steam = ingest(join(dir, "steam.json"), "steampipe");
  assert.equal(steam.findings.length, 1);
  assert.equal(steam.findings[0].title, "Steampipe: c1");
  const merged = mergeScan(scout, steam);
  assert.equal(merged.findings.length, 3);
  assert.equal(mergeScan(scout, scout).findings.length, scout.findings.length);
});

test("a local hash is present only when the range file says so", () => {
  const value = "not-a-real-secret-" + "abc";
  const hash = createHash("sha256").update(value).digest("hex").toUpperCase();
  assert.equal(pwned(value, `${hash}:3\n`), "present");
  assert.equal(pwned(value, `${hash}:0\n`), "absent");
  assert.equal(pwned("other-value", `${hash}:3\n`), "absent");
  const file = join(project({}), "range.txt");
  writeFileSync(file, `${hash}:2\n`);
  const run = spawnSync(process.execPath, [CLI, "pwned", file], { input: value, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout, "present\n");
  assert.doesNotMatch(run.stdout + run.stderr, /not-a-real-secret/);
});

test("notify text is counts only, and watch-org does not call the network without a token", async () => {
  const body = bodyOf({ findings: [{ excerpt: "sb_secret_should_not_appear" }], summary: { bySeverity: { high: 1 } } });
  assert.equal(JSON.parse(body).findings, 1);
  assert.doesNotMatch(body, /sb_secret/);
  assert.match(plan("acme"), /\/orgs\/acme\/repos/);
  const saved = process.env.GITHUB_TOKEN;
  const savedGh = process.env.GH_TOKEN;
  delete process.env.GITHUB_TOKEN;
  delete process.env.GH_TOKEN;
  try {
    await assert.rejects(() => run("acme"), /Nothing was contacted/);
  } finally {
    if (saved === undefined) delete process.env.GITHUB_TOKEN;
    else process.env.GITHUB_TOKEN = saved;
    if (savedGh === undefined) delete process.env.GH_TOKEN;
    else process.env.GH_TOKEN = savedGh;
  }
});

test("intel sync builds a snapshot from local zips and can keep one ecosystem", () => {
  const zip = (files) => {
    const local = [], central = [];
    let at = 0;
    for (const [name, text] of Object.entries(files)) {
      const data = Buffer.from(text), n = Buffer.from(name);
      const l = Buffer.alloc(30), c = Buffer.alloc(46);
      l.writeUInt32LE(0x04034b50, 0); l.writeUInt32LE(data.length, 18); l.writeUInt16LE(n.length, 26);
      c.writeUInt32LE(0x02014b50, 0); c.writeUInt32LE(data.length, 20); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(at, 42);
      local.push(l, n, data); central.push(c, n);
      at += 30 + n.length + data.length;
    }
    const dir = Buffer.concat(central), end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0); end.writeUInt32LE(dir.length, 12); end.writeUInt32LE(at, 16);
    return Buffer.concat([...local, dir, end]);
  };
  const doc = (eco, name) => JSON.stringify({ id: name.toUpperCase(), affected: [{ package: { ecosystem: eco, name }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] }] });
  const dir = project({ "a.zip": zip({ "npm.json": doc("npm", "left-pad"), "mvn.json": doc("Maven", "g:a") }) });
  const out = join(dir, "out.json");
  const run = spawnSync(process.execPath, [CLI, "intel", "sync", dir, "--out", out, "maven"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const packages = JSON.parse(readFileSync(out, "utf8")).packages;
  assert.deepEqual(Object.keys(packages), ["maven\0g:a"]);
});

test("watch rejects a bad interval and runs once", () => {
  const root = project({ "a.js": "const n = 1;\n" });
  const bad = spawnSync(process.execPath, [CLI, "watch", root, "--every", "0"], { encoding: "utf8" });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /--every/);
  const once = spawnSync(process.execPath, [CLI, "watch", root, "--max-runs", "1", "--no-report"], { encoding: "utf8" });
  assert.equal(once.status, 0, once.stderr);
  assert.match(once.stdout, /First run/);
});
