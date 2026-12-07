/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import { packBundle, keyIdOf } from "../scripts/intel-pack.mjs";
import { readBundle, parseAge, advisoriesOf, keyId } from "../dist/intel.js";

const CLI = resolve("dist/cli.js");
const scratch = () => mkdtempSync(join(tmpdir(), "vs-intel-"));
const pems = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { publicKey: publicKey.export({ type: "spki", format: "pem" }), privateKey: privateKey.export({ type: "pkcs8", format: "pem" }) };
};
const NOW = new Date("2026-12-02T00:00:00Z");
const advisoryFile = (id = "T-1") => gzipSync(Buffer.from(JSON.stringify({ generated: "2026-12-01", packages: { "npm\0left-pad": [{ id, introduced: "0", fixed: "9.9.9", severity: "high" }] } })));
const make = (keys, { when = "2026-12-01T00:00:00Z", files, schema } = {}) =>
  packBundle({ files: files ?? new Map([["advisories/npm.json.gz", advisoryFile()]]), sources: [{ name: "Test data", version: "1", license: "CC0-1.0" }], generatedAt: when, privateKey: keys.privateKey, ...(schema ? { schema } : {}) });
const trustedOf = (keys, extra = {}) => [{ id: keyId(keys.publicKey), publicKey: keys.publicKey, ...extra }];
const rejects = (buffer, trusted, pattern) => assert.throws(() => readBundle(buffer, trusted, NOW), pattern);

/** Rebuilds a tar.gz with one entry changed, without re-signing, to imitate an attacker. */
function retar(buffer, change) {
  const tar = gunzipSync(buffer);
  const out = [];
  for (let at = 0; at + 512 <= tar.length; ) {
    const head = tar.subarray(at, at + 512);
    if (head.every((b) => b === 0)) break;
    const name = head.toString("utf8", 0, 100).replace(/\0.*$/s, "");
    const size = parseInt(head.toString("utf8", 124, 135), 8);
    const data = tar.subarray(at + 512, at + 512 + size);
    out.push({ name, data: Buffer.from(data) });
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return packRaw(change(out));
}
function packRaw(entries) {
  const parts = [];
  for (const { name, data } of entries) {
    const head = Buffer.alloc(512);
    head.write(name, 0);
    head.write("0000644\0", 100);
    head.write("0000000\0", 108);
    head.write("0000000\0", 116);
    head.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
    head.write("00000000000\0", 136);
    head.write("        ", 148);
    head.write("0", 156);
    head.write("ustar\0", 257);
    head.write("00", 263);
    let sum = 0;
    for (const b of head) sum += b;
    head.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
    parts.push(head, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]));
}

test("a signed bundle verifies and is deterministic", () => {
  const keys = pems();
  const a = make(keys);
  assert.deepEqual(a, make(keys));
  const bundle = readBundle(a, trustedOf(keys), NOW);
  assert.equal(bundle.manifest.keyId, keyIdOf(keys.privateKey));
  assert.equal(bundle.manifest.files.length, 1);
  assert.equal(advisoriesOf(bundle).get("npm\0left-pad")[0].id, "T-1");
});

test("a bundle is refused when it was changed, or the key, schema, date or file list is wrong", () => {
  const keys = pems();
  const good = make(keys);
  rejects(good, [], /not trusted/);
  rejects(good, trustedOf(pems()).map((k) => ({ ...k, id: keyId(keys.publicKey) })), /signature does not match/);
  rejects(good, trustedOf(keys, { notAfter: "2026-01-01" }), /expired/);
  rejects(Buffer.from("not a bundle"), trustedOf(keys), /not an intel bundle/);
  rejects(retar(good, (e) => e.filter((x) => x.name !== "manifest.sig")), trustedOf(keys), /no manifest or no signature/);
  rejects(retar(good, (e) => e.map((x) => (x.name === "advisories/npm.json.gz" ? { ...x, data: Buffer.concat([x.data.subarray(0, 5), Buffer.from([x.data[5] ^ 1]), x.data.subarray(6)]) } : x))), trustedOf(keys), /does not match the manifest/);
  rejects(retar(good, (e) => [...e, { name: "advisories/extra.json", data: Buffer.from("{}") }]), trustedOf(keys), /not in the manifest/);
  rejects(retar(good, (e) => [...e, { name: "../escape.json", data: Buffer.from("{}") }]), trustedOf(keys), /unsafe file name/);
  rejects(retar(good, (e) => e.map((x) => (x.name === "manifest.json" ? { ...x, data: Buffer.from(x.data.toString().replace("2026-12-01", "2026-12-02")) } : x))), trustedOf(keys), /signature does not match/);
  rejects(make(keys, { schema: 2 }), trustedOf(keys), /schema 2 is not supported/);
  rejects(make(keys, { when: "2027-06-01T00:00:00Z" }), trustedOf(keys), /future/);
});

test("age limits are parsed strictly", () => {
  assert.equal(parseAge("72h"), 72 * 3600000);
  assert.equal(parseAge("2w"), 14 * 86400000);
  for (const bad of ["0d", "3", "d", "-1d", "3 d", "1.5d", "3m", ""]) assert.throws(() => parseAge(bad), /number with h, d or w/);
});

test("the intel command imports, shows, exports and refuses an older bundle", () => {
  const keys = pems();
  const dir = scratch();
  const env = { ...process.env, VIGILSUTRA_INTEL_DIR: join(dir, "store") };
  const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: dir, env });
  writeFileSync(join(dir, "pub.pem"), keys.publicKey);
  writeFileSync(join(dir, "new.tar.gz"), make(keys));
  writeFileSync(join(dir, "old.tar.gz"), make(keys, { when: "2026-11-01T00:00:00Z" }));
  assert.match(run("intel", "status").stdout, /No intel bundle installed/);
  assert.match(run("intel", "verify", "new.tar.gz").stderr, /not trusted/);
  assert.match(run("intel", "import", "new.tar.gz").stderr, /not trusted/);
  assert.equal(existsSync(join(dir, "store", "bundle.tar.gz")), false);
  assert.match(run("intel", "trust", "pub.pem").stdout, /Trusted key [0-9a-f]{16}/);
  assert.equal(run("intel", "trust", "new.tar.gz").status, 2);
  assert.match(run("intel", "verify", "new.tar.gz").stdout, /Valid bundle dated 2026-12-01/);
  assert.match(run("intel", "import", "new.tar.gz").stdout, /Installed intel bundle dated 2026-12-01/);
  assert.match(run("intel", "status").stdout, /Installed intel bundle dated 2026-12-01/);
  const older = run("intel", "import", "old.tar.gz");
  assert.equal(older.status, 2);
  assert.match(older.stderr, /older than the installed one/);
  assert.match(run("intel", "import", "old.tar.gz", "--allow-older").stdout, /Replaced the bundle dated 2026-12-01/);
  assert.equal(run("intel", "export", "copy.tar.gz").status, 0);
  assert.deepEqual(readFileSync(join(dir, "copy.tar.gz")), readFileSync(join(dir, "old.tar.gz")));
  // A changed installed file is ignored, never trusted.
  const stored = readFileSync(join(dir, "store", "bundle.tar.gz"));
  writeFileSync(join(dir, "store", "bundle.tar.gz"), stored.subarray(0, stored.length - 40));
  assert.notEqual(run("intel", "status").status, 0);
  assert.equal(run("intel", "bogus").status, 2);
});

test("audit uses the installed bundle, --no-intel ignores it, and --max-intel-age gates", () => {
  const keys = pems();
  const dir = scratch();
  const env = { ...process.env, VIGILSUTRA_INTEL_DIR: join(dir, "store") };
  const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: dir, env });
  const project = join(dir, "app");
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: { "left-pad": "1.0.0" } }));
  writeFileSync(join(project, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app", dependencies: { "left-pad": "1.0.0" } }, "node_modules/left-pad": { version: "1.0.0" } } }));
  const json = (...extra) => {
    const r = run("audit", project, "--format", "json", "--no-history", "--no-report", ...extra);
    return { status: r.status, data: JSON.parse(r.stdout || "{}") };
  };
  assert.equal(JSON.stringify(json().data.findings).includes("T-9"), false);
  writeFileSync(join(dir, "pub.pem"), keys.publicKey);
  writeFileSync(join(dir, "b.tar.gz"), make(keys, { when: new Date(Date.now() - 86400000).toISOString(), files: new Map([["advisories/npm.json.gz", advisoryFile("T-9")]]) }));
  assert.equal(run("intel", "trust", "pub.pem").status, 0);
  assert.equal(run("intel", "import", "b.tar.gz").status, 0);
  const withBundle = json();
  assert.equal(withBundle.data.intel.source, "bundle");
  assert.ok(JSON.stringify(withBundle.data.findings).includes("T-9"), "the advisory comes from the bundle");
  const without = json("--no-intel");
  assert.equal(without.data.intel.source, "snapshot");
  assert.equal(JSON.stringify(without.data.findings).includes("T-9"), false);
  assert.notEqual(json("--max-intel-age", "3d").status, 3);
  assert.equal(json("--max-intel-age", "1h").status, 3);
  assert.equal(json("--max-intel-age", "soon").status, 2);
});

test("the key shipped in the package is a valid Ed25519 public key with a matching id", async () => {
  const { shippedKeys } = await import("../dist/intel.js");
  const { createPublicKey } = await import("node:crypto");
  const keys = shippedKeys();
  assert.ok(keys.length >= 1);
  for (const k of keys) {
    assert.equal(createPublicKey(k.publicKey).asymmetricKeyType, "ed25519");
    assert.equal(k.id, keyId(k.publicKey));
    assert.match(k.notAfter ?? "2099-01-01", /^\d{4}-\d{2}-\d{2}$/);
  }
});
