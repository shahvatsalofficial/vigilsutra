/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { packBundle } from "../scripts/intel-pack.mjs";
import { parseEol } from "../scripts/intel-sources.mjs";
import { readStack } from "../dist/stack.js";
import { assess, eolCalendar } from "../dist/eol.js";

const CLI = resolve("dist/cli.js");
const project = (files) => {
  const dir = mkdtempSync(join(tmpdir(), "vs-stack-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
};
const FILES = {
  ".nvmrc": "v18.17.0\n",
  ".python-version": "3.8.1\n",
  "package.json": JSON.stringify({ name: "app", engines: { node: ">=18" } }, null, 2),
  "docker-compose.yml": "services:\n  db:\n    image: postgres:12.3-alpine\n  mongo:\n    image: mongo:4.4\n  cache:\n    image: redis\n  bus:\n    image: apache/kafka:3.7.0\n  own:\n    image: ghcr.io/acme/tool:2.1\n",
  "build.gradle": "sourceCompatibility = \"17\"\n",
  Dockerfile: "FROM node:18-alpine AS build\nFROM build\nFROM debian:bookworm-slim\nFROM ${BASE}\n",
  "main.tf": 'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n      version = "~> 5.0"\n    }\n  }\n}\nresource "aws_db_instance" "a" {\n  engine = "postgres"\n  engine_version = "12.3"\n}\n',
  ".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n",
  "Chart.yaml": "apiVersion: v2\nname: mine\nversion: 1.0.0\ndependencies:\n  - name: postgresql\n    version: 12.1.0\n",
  "mkdocs.yml": "theme:\n  image: logo:1.0\n"
};
const RAW = {
  schema_version: "1.2.1",
  generated_at: "2026-12-01T00:00:00Z",
  result: [
    { name: "nodejs", label: "Node.js", releases: [{ name: "18", releaseDate: "2022-04-19", isEol: true, eolFrom: "2025-04-30", latest: { name: "18.20.8" } }] },
    { name: "python", label: "Python", releases: [{ name: "3.8", isEol: true, eolFrom: "2024-10-07" }, { name: "3", isEol: false }] },
    { name: "postgresql", label: "PostgreSQL", releases: [{ name: "12", isEol: true, eolFrom: "2024-11-21" }] },
    { name: "mongodb", label: "MongoDB", releases: [{ name: "4.4", isEol: false, eoasFrom: "2023-01-01", eolFrom: "2027-01-15" }] },
    { name: "debian", label: "Debian", releases: [{ name: "12", codename: "Bookworm", isEol: false, eolFrom: "2030-06-30" }] },
    { name: "../bad", releases: [{ name: "1" }] }
  ]
};
const find = (list, name, file) => list.find((i) => (i.item ?? i).name === name && (!file || (i.item ?? i).file === file));

test("the inventory lists runtimes, images, services, actions and what it could not identify, the same way each time", () => {
  const dir = project(FILES);
  const stack = readStack(dir);
  assert.deepEqual(stack, readStack(dir));
  assert.equal(find(stack.items, "nodejs", ".nvmrc").version, "18.17.0");
  assert.equal(find(stack.items, "postgres", "docker-compose.yml").cpe, "cpe:2.3:a:postgresql:postgresql:12.3:*:*:*:*:*:*:*");
  assert.equal(find(stack.items, "mongo").product, "mongodb");
  assert.equal(find(stack.items, "debian").version, "bookworm");
  assert.equal(find(stack.items, "postgres", "main.tf").kind, "service");
  assert.equal(find(stack.items, "apache/kafka").product, "apache-kafka");
  assert.equal(find(stack.items, "apache/kafka").cpe, "cpe:2.3:a:apache:kafka:3.7.0:*:*:*:*:*:*:*");
  assert.equal(find(stack.items, "java", "build.gradle").version, "17");
  assert.equal(find(stack.items, "hashicorp/aws").version, "~> 5.0");
  assert.equal(find(stack.items, "actions/checkout").version, "v4");
  assert.equal(find(stack.items, "helm:postgresql").version, "12.1.0");
  assert.equal(find(stack.items, "helm:mine"), undefined);
  assert.equal(find(stack.items, "logo"), undefined, "image: in unrelated YAML is not an image");
  assert.deepEqual(stack.notIdentified.map((u) => u.text).sort(), ["${BASE}", "redis"]);
  const bom = JSON.parse(spawnSync(process.execPath, [CLI, "stack", dir, "--format", "cyclonedx"], { encoding: "utf8" }).stdout);
  const again = JSON.parse(spawnSync(process.execPath, [CLI, "stack", dir, "--format", "cyclonedx"], { encoding: "utf8" }).stdout);
  assert.equal(bom.serialNumber, again.serialNumber);
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  const purls = bom.components.map((c) => c.purl);
  for (const purl of ["pkg:docker/mongo@4.4", "pkg:generic/nodejs@18.17.0", "pkg:github/actions/checkout@v4"]) assert.ok(purls.includes(purl), purl);
});

test("end of life is judged from the data only, with no guessing", () => {
  const data = parseEol(JSON.stringify(RAW));
  assert.equal(data.sourceSchema, "1.2.1");
  assert.equal(data.products["../bad"], undefined);
  assert.throws(() => parseEol('{"result":[]}'), /no product/);
  const results = assess(readStack(project(FILES)).items, data, "2026-12-04", 90);
  assert.deepEqual([find(results, "nodejs", ".nvmrc").state, find(results, "nodejs", ".nvmrc").eolFrom, find(results, "nodejs", ".nvmrc").latest], ["eol", "2025-04-30", "18.20.8"]);
  assert.equal(find(results, "nodejs", "package.json").why, "the version is a range");
  assert.equal(find(results, "python").eolFrom, "2024-10-07", "the longest matching cycle wins");
  assert.equal(find(results, "postgres", "main.tf").state, "eol");
  assert.deepEqual([find(results, "mongo").state, find(results, "mongo").daysLeft, find(results, "mongo").securityOnly], ["ending", 42, true]);
  assert.equal(assess(readStack(project(FILES)).items, data, "2026-12-04", 30).find((r) => r.item.name === "mongo").state, "supported");
  assert.equal(find(results, "debian").cycle, "12");
  assert.equal(find(results, "ghcr.io/acme/tool").state, "unknown");
  assert.match(find(results, "helm:postgresql").why, /no lifecycle product/);
  const ics = eolCalendar(results, "2026-12-04T00:00:00.000Z");
  assert.match(ics, /DTSTART;VALUE=DATE:20270115\r\n/);
  assert.equal(ics.match(/UID:postgresql-12@vigilsutra/g).length, 1);
  const odd = { item: { product: "p", file: String.raw`a\b;c,d` }, cycle: "1", eolFrom: "2027-01-01" };
  assert.ok(eolCalendar([odd], "2026-12-04T00:00:00.000Z").includes(String.raw`Used in a\\b\;c\,d.`));
});

test("the eol command needs bundle data and gates on it", () => {
  const dir = project(FILES);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const env = { ...process.env, VIGILSUTRA_INTEL_DIR: join(dir, "store") };
  const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd: dir, env });
  const none = run("eol", ".", "--fail-on-eol");
  assert.equal(none.status, 3);
  assert.match(none.stderr, /no end-of-life data/);
  const bundle = packBundle({ files: new Map([["eol.json", Buffer.from(JSON.stringify(parseEol(JSON.stringify(RAW))))]]), sources: [{ name: "Test", license: "MIT" }], generatedAt: new Date(Date.now() - 1000).toISOString(), privateKey: privateKey.export({ type: "pkcs8", format: "pem" }) });
  writeFileSync(join(dir, "b.tar.gz"), bundle);
  writeFileSync(join(dir, "pub.pem"), publicKey.export({ type: "spki", format: "pem" }));
  assert.equal(run("intel", "trust", "pub.pem").status, 0);
  assert.equal(run("intel", "import", "b.tar.gz").status, 0);
  const table = run("eol", ".");
  assert.equal(table.status, 0);
  assert.match(table.stdout, /END OF LIFE\s+nodejs 18\.17\.0 since 2025-04-30/);
  assert.equal(run("eol", ".", "--fail-on-eol", "--ics", "eol.ics").status, 1);
  assert.match(readFileSync(join(dir, "eol.ics"), "utf8"), /BEGIN:VCALENDAR/);
  assert.equal(JSON.parse(run("eol", ".", "--format", "json").stdout).dataDate, "2026-12-01");
  assert.equal(run("eol", ".", "--warn-days", "soon").status, 2);
  assert.equal(run("eol", ".", "--format", "xml").status, 2);
});
