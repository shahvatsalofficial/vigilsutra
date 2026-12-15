/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { gzipSync } from "node:zlib";
import { packBundle } from "../scripts/intel-pack.mjs";
import { ecosystemBytes, isCurrent, parseEpss, parseKev, splitByEcosystem } from "../scripts/intel-sources.mjs";
import { readBundle, keyId, advisoriesOf } from "../dist/intel.js";
import { threatOf, threatFor } from "../dist/threat-data.js";
import { threatGate } from "../dist/engine.js";

const CLI = resolve("dist/cli.js");

test("ecosystem shard sizes count only advisory files", () => {
  const files = new Map([["advisories/npm.json.gz", Buffer.alloc(12)], ["kev.json", Buffer.alloc(99)], ["advisories/not a name.json.gz", Buffer.alloc(4)]]);
  assert.deepEqual(ecosystemBytes(files), { npm: 12 });
});

test("ecosystem shard sizes count only advisory files", () => {
  const files = new Map([["advisories/npm.json.gz", Buffer.alloc(12)], ["kev.json", Buffer.alloc(99)], ["advisories/not a name.json.gz", Buffer.alloc(4)]]);
  assert.deepEqual(ecosystemBytes(files), { npm: 12 });
});

test("the known-exploited and score files are read strictly", () => {
  const kev = parseKev(JSON.stringify({ dateReleased: "2026-12-01T10:00:00Z", vulnerabilities: [{ cveID: "CVE-2021-44228" }, { cveID: "bad" }, { cveID: "CVE-2021-44228" }, {}] }));
  assert.deepEqual(kev, { date: "2026-12-01", cves: ["CVE-2021-44228"], due: {}, ransomware: [] });
  const dated = parseKev(JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2021-44228", dueDate: "2021-12-24", knownRansomwareCampaignUse: "Known" }, { cveID: "CVE-2021-44229", dueDate: "soon", knownRansomwareCampaignUse: "Unknown" }] }));
  assert.deepEqual(dated.due, { "CVE-2021-44228": "2021-12-24" });
  assert.deepEqual(dated.ransomware, ["CVE-2021-44228"]);
  assert.throws(() => parseKev("{}"), /no vulnerability list/);
  assert.throws(() => parseKev(JSON.stringify({ vulnerabilities: [{ cveID: "x" }] })), /no CVE/);
  const epss = parseEpss("#model_version:v2025.03.14,score_date:2026-12-01T00:00:00Z\ncve,epss,percentile\nCVE-2021-44228,0.97,1\nCVE-2020-0001,1.5,1\nnot-a-cve,0.1,0\nCVE-2020-0002,,0\n");
  assert.deepEqual(epss, { date: "2026-12-01", scores: { "CVE-2021-44228": 0.97 }, percentiles: { "CVE-2021-44228": 1 } });
  assert.throws(() => parseEpss("cve,epss\n"), /no scores/);
});

test("advisory tables are split per ecosystem and an odd name is refused", () => {
  const shards = splitByEcosystem({ packages: { "npm\0a": [1], "pypi\0b": [2], "npm\0c": [3] } });
  assert.deepEqual([...shards.keys()].sort(), ["npm", "pypi"]);
  assert.equal(Object.keys(shards.get("npm")).length, 2);
  assert.throws(() => splitByEcosystem({ packages: { "../x\0a": [1] } }), /unexpected ecosystem/);
});

function bundleWith(extra) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ type: "spki", format: "pem" });
  const priv = privateKey.export({ type: "pkcs8", format: "pem" });
  const advisories = gzipSync(Buffer.from(JSON.stringify({ generated: "2026-12-01", packages: { "npm\0left-pad": [{ id: "GHSA-aaaa-bbbb-cccc", introduced: "0", fixed: "9.9.9", severity: "high", aliases: ["CVE-2030-0001"] }] } })));
  const files = new Map([["advisories/npm.json.gz", advisories], ...extra]);
  const buffer = packBundle({ files, sources: [{ name: "t", license: "CC0-1.0" }], generatedAt: new Date(Date.now() - 3600000).toISOString(), privateKey: priv });
  return { buffer, pub, trusted: [{ id: keyId(pub), publicKey: pub }] };
}
const kevFile = (cves) => ["kev.json", Buffer.from(JSON.stringify({ date: "2026-12-01", cves }))];
const epssFile = (scores) => ["epss.json.gz", gzipSync(Buffer.from(JSON.stringify({ date: "2026-12-01", scores })))];

test("threat data is read from a bundle and matched through CVE aliases", () => {
  const { buffer, trusted } = bundleWith([kevFile(["CVE-2030-0001"]), epssFile({ "CVE-2030-0001": 0.42, "CVE-2030-0002": 0.9 })]);
  const data = threatOf(readBundle(buffer, trusted));
  assert.equal(data.kev.size, 1);
  assert.equal(data.epssDate, "2026-12-01");
  const both = threatFor([{ id: "GHSA-aaaa-bbbb-cccc", introduced: "0", severity: "high", aliases: ["CVE-2030-0001"] }], data);
  assert.deepEqual(both, { exploited: true, epss: 0.42 });
  assert.deepEqual(threatFor([{ id: "GHSA-x", introduced: "0", severity: "low" }], data), { exploited: false });
  const bare = bundleWith([]);
  assert.equal(threatOf(readBundle(bare.buffer, bare.trusted)), undefined);
});

test("the gate cannot pass without data and judges by the data it has", () => {
  const dep = (x) => ({ intel: { source: "bundle", generatedAt: "x", threat: true }, findings: [{ dependency: x }] });
  assert.equal(threatGate({ findings: [] }, false, undefined), "pass");
  assert.equal(threatGate({ findings: [], intel: { source: "snapshot", generatedAt: "x" } }, true), "nodata");
  assert.equal(threatGate(dep({ exploited: true }), true), "fail");
  assert.equal(threatGate(dep({ epss: 0.2 }), true), "pass");
  assert.equal(threatGate(dep({ epss: 0.2 }), false, 0.2), "fail");
  assert.equal(threatGate(dep({ epss: 0.19 }), false, 0.2), "pass");
});

test("audit marks exploited packages and --fail-on-kev and --min-epss gate on them", () => {
  const { buffer, pub } = bundleWith([kevFile(["CVE-2030-0001"]), epssFile({ "CVE-2030-0001": 0.42 })]);
  const dir = mkdtempSync(join(tmpdir(), "vs-intel-data-"));
  const env = { ...process.env, VIGILSUTRA_INTEL_DIR: join(dir, "store") };
  const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: dir, env });
  const app = join(dir, "app");
  mkdirSync(app, { recursive: true });
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: { "left-pad": "1.0.0" } }));
  writeFileSync(join(app, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app", dependencies: { "left-pad": "1.0.0" } }, "node_modules/left-pad": { version: "1.0.0" } } }));
  writeFileSync(join(dir, "pub.pem"), pub);
  writeFileSync(join(dir, "b.tar.gz"), buffer);
  const audit = (...extra) => run("audit", app, "--format", "json", "--no-history", "--no-report", ...extra);
  // No bundle yet: the gates cannot pass.
  assert.equal(audit("--fail-on-kev").status, 3);
  assert.equal(run("intel", "trust", "pub.pem").status, 0);
  assert.equal(run("intel", "import", "b.tar.gz").status, 0);
  const plain = JSON.parse(audit().stdout);
  assert.equal(plain.intel.threat, true);
  const dependency = plain.findings.find((f) => f.dependency)?.dependency;
  assert.equal(dependency.exploited, true);
  assert.equal(dependency.epss, 0.42);
  assert.equal(audit("--fail-on-kev").status, 1);
  assert.equal(audit("--min-epss", "0.4").status, 1);
  assert.equal(audit("--min-epss", "0.5").status, 0);
  assert.equal(audit("--min-epss", "2").status, 2);
  assert.equal(audit("--no-intel", "--fail-on-kev").status, 3);
});

/** A zip holding one stored (uncompressed) entry, enough for the advisory builder. */
function zipOf(name, text) {
  const data = Buffer.from(text);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt16LE(name.length, 28);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt32LE(46 + name.length, 12);
  end.writeUInt32LE(30 + name.length + data.length, 16);
  return Buffer.concat([local, Buffer.from(name), data, central, Buffer.from(name), end]);
}

test("the scheduled job's script builds a bundle the scanner accepts, and skips unchanged data", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ type: "spki", format: "pem" });
  const dir = mkdtempSync(join(tmpdir(), "vs-intel-job-"));
  const src = join(dir, "src");
  mkdirSync(src);
  for (const eco of ["npm", "PyPI", "Go", "crates.io", "Packagist", "RubyGems", "Maven", "NuGet"]) {
    writeFileSync(join(src, `${eco}.zip`), zipOf("a.json", JSON.stringify({ id: `GHSA-${eco}`, aliases: ["CVE-2030-0001"], affected: [{ package: { ecosystem: eco, name: "demo" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] }] })));
  }
  writeFileSync(join(src, "kev.json"), JSON.stringify({ dateReleased: "2026-12-01", vulnerabilities: [{ cveID: "CVE-2030-0001" }] }));
  writeFileSync(join(src, "eol.json"), JSON.stringify({ schema_version: "1.2.1", generated_at: "2026-12-01T00:00:00Z", result: [{ name: "nodejs", releases: [{ name: "18", eolFrom: "2025-04-30" }] }] }));
  writeFileSync(join(src, "epss.csv.gz"), gzipSync("#score_date:2026-12-01\ncve,epss,percentile\nCVE-2030-0001,0.5,0.9\n"));
  const env = { ...process.env, INTEL_SIGNING_KEY: privateKey.export({ type: "pkcs8", format: "pem" }) };
  const job = (...extra) => spawnSync(process.execPath, [resolve("scripts/make-latest-intel.mjs"), "--source-dir", src, "--out-dir", join(dir, "out"), ...extra], { encoding: "utf8", env });
  const first = job();
  assert.equal(first.status, 0, first.stderr);
  assert.equal(first.stdout.includes("PRIVATE KEY") || first.stderr.includes("PRIVATE KEY"), false);
  const bundle = readBundle(readFileSync(join(dir, "out", "intel-latest.tar.gz")), [{ id: keyId(pub), publicKey: pub }]);
  assert.equal(bundle.manifest.files.length, 12);
  assert.equal(threatOf(bundle).kev.size, 1);
  // The whole path: an OSV record under a GHSA id must reach the known-exploited list through its CVE alias.
  const advisory = advisoriesOf(bundle).get("npm\0demo");
  assert.deepEqual(advisory[0].aliases, ["CVE-2030-0001"]);
  assert.deepEqual(threatFor(advisory, threatOf(bundle)), { exploited: true, epss: 0.5, percentile: 0.9 });
  const again = job("--previous", join(dir, "out", "latest.json"));
  assert.match(again.stdout, /^unchanged$/m, again.stderr);
  const latest = join(dir, "out", "latest.json");
  assert.match(job("--previous", latest, "--sources-tag", "t1").stdout, /^published/m);
  assert.equal(JSON.parse(readFileSync(latest, "utf8")).sourcesTag, "t1");
  assert.match(job("--check", "--previous", latest, "--sources-tag", "t1").stdout, /^current$/m);
  assert.match(job("--check", "--previous", latest, "--sources-tag", "t2").stdout, /^stale$/m);
  assert.match(job("--previous", latest, "--sources-tag", "t1").stdout, /^unchanged$/m);
  writeFileSync(join(src, "kev.json"), "{}");
  assert.equal(job().status, 1);
});

test("splitting a table the size of the real one stays fast", () => {
  const packages = Object.fromEntries(Array.from({ length: 260000 }, (_, i) => [`${i % 2 ? "npm" : "pypi"}\0p${i}`, []]));
  const started = Date.now();
  const shards = splitByEcosystem({ packages });
  assert.equal(Object.keys(shards.get("npm")).length, 130000);
  assert.ok(Date.now() - started < 30000, "linear, not quadratic");
});

test("CI loads the hourly bundle and the publisher refreshes it every hour", () => {
  const intel = readFileSync(".github/workflows/intel.yml", "utf8");
  const reusable = readFileSync(".github/workflows/reusable-vigilsutra.yml", "utf8");
  const action = readFileSync("action.yml", "utf8");
  assert.equal((intel.match(/--max-age-hours 1/g) || []).length, 2);
  assert.match(readFileSync("scripts/make-latest-intel.mjs", "utf8"), /max-age-hours"\) \?\? 1\)/);
  for (const text of [reusable, action]) {
    assert.match(text, /releases\/download\/intel-latest/);
    assert.match(text, /sha256sum -c intel-latest\.tar\.gz\.sha256/);
    assert.match(text, /intel verify/);
    assert.match(text, /intel import/);
    assert.match(text, /--max-intel-age 36h/);
    assert.match(text, /VIGILSUTRA_INTEL_DIR/);
  }
  assert.match(reusable, /default: true\n      node-version/);
});

test("a run is skipped only when every source tag matches and the bundle is young", () => {
  const now = Date.parse("2026-12-03T12:00:00Z");
  const previous = { sourcesTag: "abc", generatedAt: "2026-12-03T06:00:00Z" };
  assert.equal(isCurrent(previous, "abc", now, 12), true);
  assert.equal(isCurrent(previous, "abc", now, 1), false);
  assert.equal(isCurrent(previous, "abd", now, 12), false);
  assert.equal(isCurrent(previous, "", now, 12), false);
  assert.equal(isCurrent({ generatedAt: previous.generatedAt }, undefined, now, 12), false);
  assert.equal(isCurrent(previous, "abc", now, 5), false);
  assert.equal(isCurrent({ ...previous, generatedAt: "nonsense" }, "abc", now, 12), false);
  assert.equal(isCurrent({ ...previous, generatedAt: "2026-12-04T00:00:00Z" }, "abc", now, 12), false);
  assert.equal(isCurrent(undefined, "abc", now, 12), false);
});

const eolFile = (products) => ["eol.json", Buffer.from(JSON.stringify({ date: "2026-12-01", products }))];

test("due dates, ransomware use and percentile reach the finding, and an overdue entry fails its gate", () => {
  const kev = ["kev.json", Buffer.from(JSON.stringify({ date: "2026-12-01", cves: ["CVE-2030-0001"], due: { "CVE-2030-0001": "2026-01-31", "CVE-2030-0009": "2026-01-01" }, ransomware: ["CVE-2030-0001"] }))];
  const epss = ["epss.json.gz", gzipSync(Buffer.from(JSON.stringify({ date: "2026-12-01", scores: { "CVE-2030-0001": 0.42 }, percentiles: { "CVE-2030-0001": 0.97349 } })))];
  const { buffer, trusted } = bundleWith([kev, epss]);
  const data = threatOf(readBundle(buffer, trusted));
  assert.deepEqual([...data.due], [["CVE-2030-0001", "2026-01-31"]], "a date for an unlisted CVE is dropped");
  const risk = threatFor([{ id: "GHSA-x", aliases: ["CVE-2030-0001"] }], data);
  assert.deepEqual(risk, { exploited: true, ransomware: true, kevDue: "2026-01-31", epss: 0.42, percentile: 0.97349 });
  const result = (dependency, intel = { threat: true, kevDates: true }) => ({ intel, findings: [{ dependency }] });
  assert.equal(threatGate(result({ kevDue: "2026-01-31" }), false, undefined, "2026-02-01"), "fail");
  assert.equal(threatGate(result({ kevDue: "2026-01-31" }), false, undefined, "2026-01-31"), "pass", "the due date itself is not overdue");
  assert.equal(threatGate(result({}), false, undefined, "2026-02-01"), "pass");
  assert.equal(threatGate(result({ exploited: true }, { threat: true }), false, undefined, "2026-02-01"), "nodata", "a bundle without dates cannot pass");
});

test("audit reports end-of-life software when the bundle has dates, and honours eol.warnDays", () => {
  const soon = new Date(Date.now() + 40 * 86400000).toISOString().slice(0, 10);
  const { buffer, pub } = bundleWith([eolFile({ nodejs: { label: "Node.js", releases: [{ name: "18", eol: "2025-04-30" }, { name: "22", eol: soon }] }, "eclipse-temurin": { label: "Eclipse Temurin", releases: [{ name: "8", eol: "2020-01-01" }] } })]);
  const root = mkdtempSync(join(tmpdir(), "vs-eol-"));
  const home = mkdtempSync(join(tmpdir(), "vs-eol-home-"));
  const project = join(root, "app");
  mkdirSync(join(project, "web"), { recursive: true });
  writeFileSync(join(project, ".nvmrc"), "18.2.0\n");
  writeFileSync(join(project, "web", ".nvmrc"), "22.1.0\n");
  writeFileSync(join(project, "Dockerfile"), "FROM eclipse-temurin:8.0.1\nUSER 1000\nHEALTHCHECK CMD true\n");
  writeFileSync(join(root, "bundle.tgz"), buffer);
  writeFileSync(join(root, "key.pem"), pub);
  const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, VIGILSUTRA_INTEL_DIR: home } });
  assert.equal(cli("intel", "trust", join(root, "key.pem")).status, 0);
  assert.equal(cli("intel", "import", join(root, "bundle.tgz")).status, 0);
  const found = () => JSON.parse(cli("audit", project, "--format", "json", "--no-report", "--no-history").stdout).findings.filter((f) => f.ruleId.startsWith("VS-EOL")).map((f) => `${f.ruleId} ${f.path}`).sort();
  assert.deepEqual(found(), ["VS-EOL-001 .nvmrc", "VS-EOL-001 Dockerfile", "VS-EOL-002 web/.nvmrc"]);
  writeFileSync(join(project, ".vigilsutra.yml"), "eol.warnDays: 10\n");
  assert.deepEqual(found(), ["VS-EOL-001 .nvmrc", "VS-EOL-001 Dockerfile"]);
  assert.equal(cli("audit", project, "--no-report", "--no-history").status, 0, "reporting alone does not fail");
  assert.equal(cli("audit", project, "--no-report", "--no-history", "--fail-on-eol").status, 1);
  writeFileSync(join(project, ".vigilsutra.yml"), "eol.fail: true\n");
  assert.equal(cli("audit", project, "--no-report", "--no-history").status, 1);
  assert.equal(cli("audit", project, "--no-report", "--no-history", "--no-intel").status, 3, "no data, no pass");
  writeFileSync(join(project, ".vigilsutra.yml"), "eol.warnDays: soon\n");
  assert.equal(cli("audit", project, "--no-report").status, 2);
  assert.equal(JSON.parse(cli("audit", project, "--format", "json", "--no-report", "--no-policy", "--no-intel").stdout).findings.filter((f) => f.ruleId.startsWith("VS-EOL")).length, 0);
});
