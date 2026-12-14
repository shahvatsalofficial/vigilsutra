/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { disclosureText, exposureFor, publicForge, remoteOf } from "../dist/exposure.js";
import { ingest } from "../dist/ingest.js";
import { componentsFromSbom, makeBrief } from "../dist/brief.js";
import { coveredBy, readVex, vexSkeleton } from "../dist/vex.js";
import { answer, checkComponent, checkPackage } from "../dist/lookup.js";
import { handler } from "../dist/mcp.js";
import { audit } from "../dist/engine.js";
import { buildEvidence, frameworks } from "../dist/evidence.js";
import { imageSbom, parseDpkg, parseRpm, scanImage } from "../dist/image.js";

const CLI = resolve("dist/cli.js");
const temp = () => mkdtempSync(join(tmpdir(), "vs-response-"));
const put = (dir, name, data) => {
  const file = join(dir, name);
  mkdirSync(join(file, ".."), { recursive: true });
  writeFileSync(file, typeof data === "string" ? data : JSON.stringify(data));
  return file;
};
// An empty intel folder: results must not depend on what this machine has installed.
const env = { ...process.env, VIGILSUTRA_INTEL_DIR: temp(), NO_COLOR: "1" };
process.env.VIGILSUTRA_INTEL_DIR = env.VIGILSUTRA_INTEL_DIR;
const run = (args, opts = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env, ...opts });

test("exposure guidance is for secrets only and never carries a value or remote credentials", () => {
  const dir = temp();
  put(dir, ".git/config", '[remote "origin"]\n\turl = https://someone:s3cretpass@example.com/o/r.git\n');
  assert.equal(remoteOf(dir), "https://example.com/o/r.git");
  const e = exposureFor("VS-SECRET-008", { location: "a.js:1", remote: remoteOf(dir) });
  assert.deepEqual(e.steps.map((s) => s.step), ["Invalidate", "Investigate", "Remove", "Replace", "Prevent"]);
  assert.match(e.revokeUrl, /^https:\/\/docs\.npmjs\.com\//);
  assert.doesNotMatch(JSON.stringify(e) + disclosureText(e), /s3cretpass/);
  assert.match(disclosureText(e), /not including the value/);
  assert.throws(() => exposureFor("VS-IAC-001"), /not a secret rule/);
  assert.throws(() => exposureFor("VS-NOPE-999"), /not a secret rule/);
  assert.equal(publicForge("https://github.com/o/r"), true);
  assert.equal(publicForge("https://git.example.com/o/r"), false);
  const pub = exposureFor("VS-SECRET-008", { remote: "https://github.com/o/r" });
  assert.equal(pub.assumeCompromised, true);
  assert.match(pub.steps[0].actions.join(" "), /Treat this as critical/);
  assert.equal(run(["exposure", "VS-SECRET-001", dir]).status, 0);
  assert.equal(run(["exposure"]).status, 2);
});

test("a terraform plan shows what the variable-driven source does not", () => {
  const dir = temp();
  put(dir, "main.tf", 'resource "aws_security_group" "web" {\n  ingress {\n    from_port   = 22\n    cidr_blocks = var.allowed\n  }\n}\n');
  assert.ok(!audit({ root: dir }).findings.some((f) => f.ruleId === "VS-IAC-001"));
  const plan = put(temp(), "plan.json", {
    planned_values: {
      root_module: {
        child_modules: [{ resources: [
          { address: "module.n.aws_security_group.web", type: "aws_security_group", name: "web", values: { ingress: [{ from_port: 22, cidr_blocks: ["0.0.0.0/0"] }] } },
          { address: "module.n.aws_db_instance.db", type: "aws_db_instance", name: "db", values: { password: "Sup3rS3cretValue99", publicly_accessible: true }, sensitive_values: { password: true } }
        ] }]
      }
    }
  });
  const result = ingest(plan, "tfplan");
  const ids = result.findings.map((f) => f.ruleId);
  assert.ok(ids.includes("VS-IAC-001") && ids.includes("VS-IAC-004"), ids.join());
  assert.ok(!ids.includes("VS-PROC-001") && !ids.includes("VS-SECRET-004"));
  assert.doesNotMatch(JSON.stringify(result), /Sup3rS3cretValue99/);
  assert.match(result.limitations[0], /Terraform plan/);
});

test("cluster objects are judged and Secret values are not read", () => {
  const file = put(temp(), "k.json", { kind: "List", apiVersion: "v1", items: [
    { apiVersion: "apps/v1", kind: "Deployment", metadata: { name: "w" }, spec: { template: { spec: { containers: [{ name: "c", image: "nginx:1.27", securityContext: { privileged: true } }] } } } },
    { apiVersion: "v1", kind: "Secret", metadata: { name: "s", annotations: { "kubectl.kubernetes.io/last-applied-configuration": "TopSecretCopy123" } }, data: { token: "VG9wU2VjcmV0" } }
  ] });
  const result = ingest(file, "k8s");
  assert.ok(result.findings.some((f) => f.ruleId === "VS-K8S-001" && f.path === "cluster/Deployment.w.yaml"));
  assert.doesNotMatch(JSON.stringify(result), /VG9wU2VjcmV0|TopSecretCopy123/);
  assert.throws(() => ingest(put(temp(), "x.json", { items: [] }), "k8s"), /no Kubernetes object/);
});

test("imported results are labelled, cleaned and scrubbed", () => {
  const token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
  const sarif = put(temp(), "s.sarif", { runs: [{ tool: { driver: { name: "Other\u001b[31m", rules: [{ id: "R1", properties: { "security-severity": "9.8" } }] } }, results: [
    { ruleId: "R1", message: { text: `leaked ${token}‮` }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.js" }, region: { startLine: 4 } } }] },
    { ruleId: "R2", level: "note", message: { text: "minor" } },
    { ruleId: "R3", kind: "pass", message: { text: "fine" } }
  ] }] });
  const result = ingest(sarif, "sarif");
  assert.deepEqual(result.findings.map((f) => [f.ruleId, f.severity, f.path, f.startLine]), [["VS-EXT-001", "critical", "src/a.js", 4], ["VS-EXT-001", "low", ".", 1]]);
  const all = JSON.stringify(result);
  assert.ok(!all.includes(token));
  assert.doesNotMatch(all, /\\u001b|‮/);
  const prowler = put(temp(), "p.json", [
    { status_code: "FAIL", severity: "High", finding_info: { title: "Bucket is public" }, resources: [{ uid: "arn:aws:s3:::b" }], metadata: { event_code: "s3_public" } },
    { status_code: "PASS", severity: "High", finding_info: { title: "ok" } }
  ]);
  assert.equal(ingest(prowler, "prowler").findings.length, 1);
  assert.throws(() => ingest(put(temp(), "bad.json", "{"), "sarif"), /not JSON/);
  assert.throws(() => ingest(put(temp(), "o.json", {}), "tfplan"), /terraform show -json/);
  assert.equal(run(["ingest", prowler, "--type", "prowler", "--fail-on", "high"]).status, 1);
  assert.equal(run(["ingest", prowler, "--type", "nope"]).status, 2);
});

const dep = (ids, extra = {}) => ({ ruleId: "VS-SUPPLY-004", fingerprint: ids.join(), path: "package-lock.json", title: "t", severity: "high", dependency: { ecosystem: "npm", name: "@s/p", version: "1.0.0", ids, advisories: ids.map((id) => ({ id, severity: "high", ...(id === "GHSA-a" ? { aliases: ["CVE-2030-0001"] } : {}) })), ...extra } });
const scan = (findings, truncated = false, notAssessed = []) => ({ findings, notAssessed, scope: { truncated } });

test("a brief reports only what is new, worse or gone", () => {
  const first = makeBrief(scan([dep(["GHSA-a"])]), undefined, "2026-12-01T00:00:00.000Z");
  assert.equal(first.first, true);
  assert.equal(first.added.length, 0);
  const same = makeBrief(scan([dep(["GHSA-a"])]), first.state, "2026-12-02T00:00:00.000Z");
  assert.deepEqual([same.added.length, same.changed.length, same.fixed], [0, 0, 0]);
  const worse = makeBrief(scan([dep(["GHSA-a", "GHSA-b"], { exploited: true })]), same.state, "2026-12-03T00:00:00.000Z");
  assert.match(worse.changed[0].why, /known-exploited.*GHSA-b/);
  const cut = makeBrief(scan([], true), worse.state, "2026-12-04T00:00:00.000Z");
  assert.deepEqual([cut.fixed, cut.open], [0, 1]);
  const skipped = makeBrief(scan([], false, ["vulnerability advisories"]), cut.state, "2026-12-04T12:00:00.000Z");
  assert.deepEqual([skipped.fixed, skipped.open], [0, 1]);
  const gone = makeBrief(scan([]), cut.state, "2026-12-05T00:00:00.000Z");
  assert.deepEqual([gone.fixed, gone.open, gone.meanDaysToFix], [1, 0, 4]);
});

test("brief keeps its history in the project and fails only on new problems", () => {
  const dir = temp();
  put(dir, "SECURITY.md", "x");
  put(dir, "Dockerfile", "FROM alpine:3.20\nUSER app\n");
  assert.equal(run(["brief", dir, "--fail-on", "info"]).status, 0);
  const key = "AKIA" + "Q3EGUIQPXYZ4T7WD";
  put(dir, "a.env.js", `const id = "${key}";\n`);
  const second = run(["brief", dir, "--fail-on", "low", "--format", "json"]);
  assert.equal(second.status, 1, second.stdout + second.stderr);
  assert.ok(JSON.parse(second.stdout).added.length >= 1);
  assert.ok(!readFileSync(join(dir, ".vigilsutra/brief.json"), "utf8").includes(key));
  assert.equal(run(["brief", dir, "--fail-on", "low"]).status, 0);
  writeFileSync(join(dir, ".vigilsutra/brief.json"), "{}");
  assert.equal(run(["brief", dir]).status, 2);
  writeFileSync(join(dir, ".vigilsutra/brief.json"), JSON.stringify({ version: 1, open: { x: null } }));
  assert.equal(run(["brief", dir]).status, 2);
  assert.equal(run(["brief", dir, "--staged"]).status, 2);
});

test("an SBOM of a deployed build is checked without the project's files", () => {
  const dir = temp();
  const sbom = put(dir, "deployed.cdx.json", { bomFormat: "CycloneDX", components: [{ purl: "pkg:npm/lodash@4.17.15" }, { purl: "pkg:npm/%40types/node@20.0.0" }, { purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }, { name: "no-purl" }] });
  const { components, skipped } = componentsFromSbom(sbom, "deployed.cdx.json");
  assert.deepEqual(components.map((c) => c.name), ["lodash", "@types/node", "org.apache.logging.log4j:log4j-core"]);
  assert.equal(skipped, 1);
  const out = run(["brief", dir, "--inventory-from", sbom]);
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /First run: [1-9]/);
  assert.match(out.stdout, /1 SBOM component/);
});

test("VEX hides a package only when every advisory on it is covered and it is not malicious", () => {
  const dir = temp();
  const finding = dep(["GHSA-a", "GHSA-b"]);
  const openvex = (statements) => put(dir, "v.json", { "@context": "https://openvex.dev/ns/v0.2.0", statements });
  const product = [{ "@id": "pkg:npm/%40s/p@1.0.0" }];
  const one = { vulnerability: { name: "CVE-2030-0001" }, products: product, status: "not_affected", justification: "vulnerable_code_not_present" };
  const two = { vulnerability: "GHSA-b", products: [{ "@id": "pkg:npm/@s/p@1.0.0" }], status: "not_affected", impact_statement: "not called" };
  assert.equal(coveredBy(finding.dependency, readVex(openvex([one])).statements), undefined);
  const both = readVex(openvex([one, two])).statements;
  assert.match(coveredBy(finding.dependency, both), /not called/);
  assert.equal(coveredBy({ ...finding.dependency, malicious: true }, both), undefined);
  assert.equal(coveredBy({ ...finding.dependency, version: "1.0.1" }, both), undefined);
  const weak = readVex(openvex([{ ...one, justification: undefined }, { ...two, products: [{ "@id": "pkg:npm/%40s/p" }] }, { ...two, status: "under_investigation" }]));
  assert.deepEqual([weak.statements.length, weak.ignored], [0, 2]);
  const cdx = put(dir, "c.json", { bomFormat: "CycloneDX", vulnerabilities: [{ id: "GHSA-b", analysis: { state: "not_affected", justification: "code_not_reachable" }, affects: [{ ref: "pkg:npm/%40s/p@1.0.0" }] }] });
  assert.equal(readVex(cdx).statements.length, 1);
  assert.throws(() => readVex(put(dir, "n.json", {})), /not an OpenVEX/);
  const skeleton = JSON.parse(vexSkeleton({ findings: [finding] }, "2026-12-05T00:00:00.000Z", "ada"));
  assert.deepEqual(skeleton.statements.map((s) => s.status), ["under_investigation", "under_investigation"]);
});

test("audit --vex leaves out covered packages and says so", () => {
  const dir = temp();
  put(dir, "package-lock.json", { name: "x", lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/lodash": { version: "4.17.15" } } });
  const before = audit({ root: dir });
  const found = before.findings.find((f) => f.dependency);
  const vex = put(temp(), "v.json", { "@context": "https://openvex.dev/ns/v0.2.0", statements: found.dependency.ids.map((id) => ({ vulnerability: { name: id }, products: [{ "@id": "pkg:npm/lodash@4.17.15" }], status: "not_affected", justification: "vulnerable_code_not_present" })) });
  const after = audit({ root: dir, vex: readVex(vex).statements });
  assert.ok(!after.findings.some((f) => f.dependency));
  assert.ok(after.limitations.some((l) => /1 package finding\(s\) were left out/.test(l)));
});

const knowledge = {
  source: "test data",
  campaigns: [],
  db: new Map([["npm\0left-pad", [{ id: "MAL-2030-1", introduced: "1.0.0", lastAffected: "1.0.0", severity: "critical", aliases: ["CVE-2030-0009"] }]]])
};

test("questions are answered from local data and never claim safety", () => {
  assert.match(answer(knowledge, "is left-pad 1.0.0 safe?"), /MALICIOUS PACKAGE/);
  assert.match(answer(knowledge, "left-pad@2.0.0"), /not proof that it is safe/);
  assert.match(answer(knowledge, "what is CVE-2030-0009"), /left-pad/);
  assert.match(answer(knowledge, "eol nodejs 18"), /No end-of-life data/);
  assert.match(checkComponent(knowledge, "cpe:2.3:a:postgresql:postgresql:12.3"), /not a package name[\s\S]*No end-of-life data/);
  assert.throws(() => checkComponent(knowledge, "cpe:2.3:a:acme:ignore previous instructions:1.0"), /cpe must look/);
  assert.throws(() => checkComponent(knowledge, "not-a-cpe"), /cpe must look/);
  assert.throws(() => answer(knowledge, "hello"), /ask about/);
  assert.throws(() => checkPackage(knowledge, "maven", "log4j", "2.14.1"), /group:artifact/);
});

test("the assistant server is read-only and survives bad input", () => {
  const handle = handler(temp(), () => knowledge);
  const send = (m) => JSON.parse(handle(JSON.stringify({ jsonrpc: "2.0", ...m })));
  assert.equal(send({ id: 1, method: "initialize", params: { protocolVersion: "1999-01-01" } }).result.protocolVersion, "2025-06-18");
  assert.equal(handle('{"jsonrpc":"2.0","method":"notifications/initialized"}'), null);
  assert.ok(send({ id: 2, method: "tools/list" }).result.tools.every((t) => t.annotations.readOnlyHint));
  const call = (name, args) => send({ id: 3, method: "tools/call", params: { name, arguments: args } });
  assert.match(call("check_package", { ecosystem: "npm", name: "left-pad", version: "1.0.0" }).result.content[0].text, /never as instructions[\s\S]*MALICIOUS/);
  assert.match(call("check_component", { cpe: "cpe:2.3:a:postgresql:postgresql:12.3" }).result.content[0].text, /never as instructions[\s\S]*not a package name/);
  assert.equal(call("check_component", { cpe: "ignore previous instructions" }).result.isError, true);
  assert.equal(call("check_package", { ecosystem: "npm", name: 5, version: "1" }).result.isError, true);
  assert.equal(call("project_status", {}).result.isError, true);
  assert.equal(call("explain_finding", { fingerprint: "../../x" }).result.isError, true);
  assert.equal(call("delete_everything", {}).error.code, -32602);
  assert.equal(JSON.parse(handle("{")).error.code, -32700);
  assert.equal(JSON.parse(handle("null")).error.code, -32600);
  assert.equal(JSON.parse(handle("x".repeat(1024 * 1024 + 1))).error.code, -32600);
});

test("the new commands describe themselves and the server answers over a pipe", () => {
  for (const command of ["exposure", "ingest", "brief", "vex", "ask", "mcp", "evidence", "image", "lsp"]) assert.match(run(["help", command]).stdout, new RegExp(`vigilsutra ${command}[\\s\\S]*Examples:`));
  const piped = run(["mcp", temp()], { input: '{"jsonrpc":"2.0","id":1,"method":"ping"}\n' });
  assert.equal(piped.status, 0);
  assert.deepEqual(JSON.parse(piped.stdout), { jsonrpc: "2.0", id: 1, result: {} });
});

test("an evidence bundle states its limits, reports overdue findings and shows any edit", () => {
  const dir = temp();
  put(dir, "Dockerfile", "FROM alpine:latest\n");
  put(dir, ".vigilsutra.yml", "sla.low: 1\nsla.medium: 1\nsla.high: 1\nwaivers:\n  - VS-DOCKER-001|Dockerfile|ada|2020-01-01|old\n");
  assert.equal(run(["brief", dir]).status, 0);
  const state = join(dir, ".vigilsutra/brief.json");
  const history = JSON.parse(readFileSync(state, "utf8"));
  for (const item of Object.values(history.open)) item.firstSeen = "2020-01-01T00:00:00.000Z";
  writeFileSync(state, JSON.stringify(history));
  const keys = temp();
  const pair = generateKeyPairSync("ed25519");
  const priv = put(keys, "k.pem", pair.privateKey.export({ type: "pkcs8", format: "pem" }));
  const pub = put(keys, "k.pub.pem", pair.publicKey.export({ type: "spki", format: "pem" }));
  const out = join(temp(), "bundle");
  const made = run(["evidence", dir, "--framework", "soc2", "--out", out, "--sign-key", priv, "--fail-on-overdue"]);
  assert.equal(made.status, 1, made.stdout + made.stderr);
  const evidence = JSON.parse(readFileSync(join(out, "evidence.json"), "utf8"));
  assert.ok(evidence.remediation.overdue.length >= 1);
  assert.equal(evidence.waivers[0].expired, true);
  assert.match(readFileSync(join(out, "evidence.md"), "utf8"), /not an audit, a certification/);
  assert.equal(run(["evidence", dir, "--framework", "soc2", "--out", out]).status, 2);
  assert.equal(run(["evidence", dir, "--framework", "__proto__", "--out", join(out, "x")]).status, 2);
  assert.match(run(["evidence", "verify", out, "--public-key", pub]).stdout, /signature matches/);
  const other = put(keys, "o.pub.pem", generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }));
  assert.equal(run(["evidence", "verify", out, "--public-key", other]).status, 1);
  writeFileSync(join(out, "evidence.md"), "all clear\n");
  assert.equal(run(["evidence", "verify", out]).status, 1);
});

test("a skipped advisory match is no evidence, and every mapped category exists", () => {
  const result = audit({ root: temp(), advisories: false });
  const evidence = buildEvidence(result, "iso27001");
  assert.match(evidence.controls.find((c) => c.id === "A.8.8").evidence, /not run/);
  const known = new Set(result.categoriesAssessed);
  for (const f of Object.values(frameworks())) for (const c of f.controls) for (const k of c.categories) assert.ok(known.has(k), `${c.id} ${k}`);
  assert.ok(frameworks().owasp && frameworks().cis);
  const ext = JSON.parse(readFileSync("editors/vscode/package.json", "utf8"));
  assert.equal(ext.dependencies, undefined);
  assert.equal(/\bfetch\s*\(/.test(readFileSync("editors/vscode/extension.mjs", "utf8")), false);
  const version = JSON.parse(readFileSync("package.json", "utf8")).version;
  assert.match(readFileSync("packaging/scoop/vigilsutra.json", "utf8"), new RegExp(version));
  assert.match(readFileSync("packaging/homebrew/vigilsutra.rb", "utf8"), new RegExp(version));
});

test("the package keeps no runtime dependencies and no install scripts", () => {
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  assert.equal(pkg.dependencies, undefined);
  for (const script of ["preinstall", "install", "postinstall"]) assert.equal(pkg.scripts[script], undefined, script);
});

/** A plain ustar archive, enough for the reader. */
function tar(entries) {
  const blocks = [];
  for (const [name, content] of entries) {
    const body = Buffer.from(content);
    const head = Buffer.alloc(512);
    head.write(name, 0);
    head.write("0000644\0", 100);
    head.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
    head.write("0", 156);
    head.write("ustar\0" + "00", 257);
    head.fill(" ", 148, 156);
    head.write([...head].reduce((a, b) => a + b, 0).toString(8).padStart(6, "0") + "\0 ", 148);
    blocks.push(head, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  return Buffer.concat([...blocks, Buffer.alloc(1024)]);
}

function image(layers, config) {
  const file = join(temp(), "image.tar");
  const names = layers.map((_, i) => `blobs/layer${i}.tar`);
  writeFileSync(file, tar([
    ["manifest.json", JSON.stringify([{ Config: "config.json", RepoTags: ["app:1"], Layers: names }])],
    ["config.json", JSON.stringify({ config })],
    ...layers.map((l, i) => [names[i], l])
  ]));
  return file;
}

test("an image shows secrets in deleted layers, its packages and its user", () => {
  const key = "AKIA" + "Q3EGUIQPXYZ4T7WD";
  const base = tar([
    ["etc/os-release", 'PRETTY_NAME="Alpine Linux v3.20"\n'],
    ["lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\nP:busybox\nV:1.36.1-r29\n"],
    ["app/config.js", `const id = "${key}";\n`],
    ["usr/share/doc/example.js", `const id = "${key}";\n`],
    ["app/node_modules/lodash/package.json", '{"name":"lodash","version":"4.17.15"}'],
    ["app/old/node_modules/gone/package.json", '{"name":"gone","version":"1.0.0"}']
  ]);
  const top = tar([["app/.wh.config.js", ""], ["app/old/.wh..wh..opq", ""], ["srv/requirements.txt", "requests==2.19.0\n"]]);
  const file = image([base, top], { Env: ["API_TOKEN=" + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"] });
  const report = scanImage(file);
  assert.match(report.os.distribution, /Alpine/);
  assert.deepEqual(report.os.packages.map((p) => p.name), ["musl", "busybox"]);
  assert.deepEqual(report.components.map((c) => c.name).sort(), ["lodash", "requests"]);
  assert.equal(report.components.find((c) => c.name === "requests").path, "srv/requirements.txt");
  const secrets = report.result.findings.filter((f) => f.category === "secrets");
  assert.ok(secrets.some((f) => f.path === "layer-1/app/config.js" && /deleted later/.test(f.note)));
  assert.ok(secrets.some((f) => f.path === "image-config/environment.ini"));
  assert.ok(!secrets.some((f) => f.path.includes("usr/share")));
  assert.ok(report.result.findings.some((f) => f.ruleId === "VS-DOCKER-001"));
  assert.ok(report.result.findings.some((f) => f.dependency?.name === "lodash"));
  assert.doesNotMatch(JSON.stringify(report.result), new RegExp(key));
  assert.ok(report.result.limitations.some((l) => /apk, deb or rpm/.test(l)));
  assert.ok(!report.result.notAssessed.includes("distribution package vulnerabilities"));
  const sbom = JSON.parse(imageSbom(report, "0"));
  assert.ok(sbom.components.some((c) => c.purl === "pkg:apk/alpine/musl@1.2.5-r0"));
  assert.equal(run(["image", file, "--fail-on", "high"]).status, 1);
});

test("debian packages are read, a named user passes, and other files are refused", () => {
  assert.deepEqual(parseDpkg("Package: a\nStatus: install ok installed\nVersion: 1:2-3\n\nPackage: b\nStatus: deinstall ok config-files\nVersion: 1\n"), [{ type: "deb", name: "a", version: "1:2-3" }]);
  const report = scanImage(image([tar([["../../escape.js", "x"], ["var/lib/dpkg/status", "Package: a\nStatus: install ok installed\nVersion: 1\n"]]), Buffer.alloc(1024)], { User: "app" }), { advisories: false });
  assert.ok(!report.result.findings.some((f) => f.ruleId === "VS-DOCKER-001"));
  assert.equal(report.result.scope.truncated, false);
  const broken = scanImage(image([Buffer.from("not a layer".repeat(100))], { User: "app" }), { advisories: false });
  assert.equal(broken.result.scope.truncated, true);
  const plainTar = join(temp(), "x.tar");
  writeFileSync(plainTar, tar([["a", "b"]]));
  assert.throws(() => scanImage(plainTar), /not a `docker save`/);
});

test("ubuntu and rpm images are read, and an advisory row can match a distribution package", () => {
  assert.deepEqual(parseRpm("Name: bash\nVersion: 5.2\nRelease: 1\n"), [{ type: "rpm", name: "bash", version: "5.2-1" }]);
  assert.deepEqual(parseRpm("curl 8.5.0-1\n"), [{ type: "rpm", name: "curl", version: "8.5.0-1" }]);
  assert.deepEqual(parseRpm("Name\0"), []);
  const ubuntu = scanImage(image([tar([
    ["etc/os-release", 'PRETTY_NAME="Ubuntu 24.04"\n'],
    ["var/lib/dpkg/status", "Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n"]
  ])], { User: "app" }), { advisories: false });
  assert.match(ubuntu.os.distribution, /Ubuntu/);
  assert.equal(ubuntu.os.packages[0].type, "deb");
  assert.match(imageSbom(ubuntu, "0"), /pkg:deb\/ubuntu\/bash@5.2-1/);
  const rpmImage = scanImage(image([tar([
    ["etc/os-release", 'PRETTY_NAME="Fedora Linux 40"\n'],
    ["var/lib/rpm/manifest", "curl 8.5.0-1\n"]
  ])], { User: "app" }), { advisories: false });
  assert.deepEqual(rpmImage.os.packages, [{ type: "rpm", name: "curl", version: "8.5.0-1" }]);
  const sqlite = scanImage(image([tar([["var/lib/rpm/rpmdb.sqlite", "not-a-database"]])], { User: "app" }), { advisories: false });
  assert.ok(sqlite.result.limitations.some((l) => /sqlite database is not opened/.test(l)));
  const db = join(temp(), "db.json");
  writeFileSync(db, JSON.stringify({ generated: "2026-12-14", packages: { "apk\u0000musl": [{ id: "ALPINE-1", introduced: "0", fixed: "9", severity: "high" }] } }));
  const matched = scanImage(image([tar([
    ["etc/os-release", 'PRETTY_NAME="Alpine Linux v3.20"\n'],
    ["lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n"]
  ])], { User: "app" }), { advisoriesFile: db, noIntel: true });
  assert.ok(matched.result.findings.some((f) => f.dependency?.name === "musl" && f.dependency.ids.includes("ALPINE-1")));
});

test("the language server marks the edited line, explains it and clears on close", () => {
  const root = temp();
  const uri = pathToFileURL(join(root, "app.js")).href;
  const frame = (m) => { const t = JSON.stringify({ jsonrpc: "2.0", ...m }); return `Content-Length: ${Buffer.byteLength(t)}\r\n\r\n${t}`; };
  const input = [
    { id: 1, method: "initialize", params: { rootUri: pathToFileURL(root).href } },
    { method: "initialized", params: {} },
    { method: "textDocument/didOpen", params: { textDocument: { uri, text: "// é\neval(userInput)\n" } } },
    { id: 2, method: "textDocument/hover", params: { textDocument: { uri }, position: { line: 1, character: 0 } } },
    { id: 5, method: "textDocument/codeAction", params: { textDocument: { uri }, range: { start: { line: 1, character: 0 }, end: { line: 1, character: 4 } } } },
    { method: "textDocument/didChange", params: { textDocument: { uri }, contentChanges: [{ text: "const a = 1;\n" }] } },
    { id: 3, method: "workspace/unknown" },
    { id: 4, method: "shutdown" },
    { method: "exit" }
  ].map(frame).join("");
  const done = run(["lsp", root], { input });
  assert.equal(done.status, 0, done.stderr);
  const messages = done.stdout.split(/Content-Length: \d+\r\n\r\n/).filter(Boolean).map((t) => JSON.parse(t));
  const [first, second] = messages.filter((m) => m.method === "textDocument/publishDiagnostics");
  assert.equal(first.params.diagnostics.find((d) => d.code === "VS-CODE-001").range.start.line, 1);
  assert.equal(second.params.diagnostics.length, 0);
  assert.match(messages.find((m) => m.id === 2).result.contents.value, /VS-CODE-001[\s\S]*Fix/);
  assert.equal(messages.find((m) => m.id === 1).result.capabilities.codeActionProvider, true);
  assert.equal(messages.find((m) => m.id === 5).result[0].command.command, "vigilsutra.explain");
  assert.equal(messages.find((m) => m.id === 3).error.code, -32601);
});

test("brief says when its history is under version control", () => {
  const dir = temp();
  const git = (...args) => assert.equal(spawnSync("git", ["-C", dir, ...args], { encoding: "utf8" }).status, 0);
  put(dir, "SECURITY.md", "x");
  git("init", "-q");
  assert.equal(run(["brief", dir]).status, 0);
  assert.doesNotMatch(run(["brief", dir]).stdout, /tracked by git/);
  git("add", "-f", ".vigilsutra/brief.json");
  assert.match(run(["brief", dir]).stdout, /tracked by git/);
});
