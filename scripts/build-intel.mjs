// Builds a signed intel bundle from files you already have. It makes no network request.
//
//   node scripts/build-intel.mjs --out intel-2026-12-01.tar.gz --key signing-key.pem \
//     --advisories advisories/db.json.gz [--generated 2026-12-01T00:00:00Z] \
//     [--file kev.json=path/to/kev.json ...] [--source "Name|version|licence|attribution" ...]
//
// --advisories takes the output of scripts/build-advisories.mjs and splits it per ecosystem.
// The private key is read from the file and never printed. Keep it off shared machines.
import { readFileSync, writeFileSync } from "node:fs";
import { gunzipSync, gzipSync } from "node:zlib";
import { packBundle } from "./intel-pack.mjs";

const args = process.argv.slice(2);
const flag = (name) => args.flatMap((a, i) => (a === `--${name}` ? [args[i + 1]] : []));
const one = (name) => flag(name)[0];
const fail = (why) => {
  console.error(`build-intel: ${why}`);
  process.exit(2);
};

const out = one("out");
const keyFile = one("key");
if (!out || !keyFile) fail("usage: node scripts/build-intel.mjs --out <bundle.tar.gz> --key <private-key.pem> --advisories <db.json[.gz]> [--file name=path] [--source 'name|version|licence|attribution']");

const files = new Map();
const advisories = one("advisories");
if (advisories) {
  let raw = readFileSync(advisories);
  if (raw[0] === 0x1f && raw[1] === 0x8b) raw = gunzipSync(raw);
  const db = JSON.parse(raw.toString("utf8"));
  const shards = new Map();
  for (const [key, list] of Object.entries(db.packages ?? {})) {
    const ecosystem = key.split("\0")[0];
    if (!/^[a-z0-9.-]+$/.test(ecosystem)) fail(`unexpected ecosystem name: ${ecosystem}`);
    shards.set(ecosystem, { ...(shards.get(ecosystem) ?? {}), [key]: list });
  }
  for (const [ecosystem, packages] of shards) files.set(`advisories/${ecosystem}.json.gz`, gzipSync(Buffer.from(JSON.stringify({ generated: db.generated, packages })), { level: 9 }));
}
for (const spec of flag("file")) {
  const at = spec.indexOf("=");
  if (at < 1) fail(`--file needs name=path: ${spec}`);
  files.set(spec.slice(0, at), readFileSync(spec.slice(at + 1)));
}
if (!files.size) fail("nothing to put in the bundle");

const sources = flag("source").map((s) => {
  const [name, version, license, attribution] = s.split("|");
  if (!name || !license) fail(`--source needs at least name|version|licence: ${s}`);
  return { name, ...(version ? { version } : {}), license, ...(attribution ? { attribution } : {}) };
});
if (!sources.length) fail("name at least one --source, so the bundle states where its data comes from and under which licence");

const generatedAt = new Date(one("generated") ?? Date.now()).toISOString();
const bundle = packBundle({ files, sources, generatedAt, privateKey: readFileSync(keyFile, "utf8") });
writeFileSync(out, bundle);
console.log(`Wrote ${out}: ${files.size} files, ${(bundle.length / 1048576).toFixed(1)} MB, dated ${generatedAt}.`);
