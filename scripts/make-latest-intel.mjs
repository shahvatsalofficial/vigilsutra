/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Run by the scheduled "intel" workflow, never by the scanner. Reads public vulnerability data that the workflow
// already downloaded, builds one signed intel bundle and writes it with a small latest.json. No network here.
// The signing key comes from the INTEL_SIGNING_KEY environment variable and is never printed.
//
//   node scripts/make-latest-intel.mjs --source-dir <folder> --out-dir intel-out [--previous latest.json] [--max-age-hours 12]
//
// With --check --previous latest.json --sources-tag <tag> it only prints "current" or "stale": whether the published
// bundle was built from sources with the same change tags and is still young enough, so nothing need be downloaded.
//
// <folder> holds <ecosystem>.zip (OSV) for each ecosystem below, kev.json (CISA), epss.csv.gz (FIRST) and
// eol.json (endoflife.date).
// Exit 0 with "unchanged" printed, and nothing written, when the data is the same as in --previous and that
// bundle is younger than --max-age-hours, so the job does not publish identical files every hour.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";
import { packBundle } from "./intel-pack.mjs";
import { ecosystemBytes, isCurrent, parseCampaigns, parseEol, parseEpss, parseKev, splitByEcosystem } from "./intel-sources.mjs";

const OSV = ["npm", "PyPI", "Go", "crates.io", "Packagist", "RubyGems", "Maven", "NuGet"];

const args = process.argv.slice(2);
const one = (name) => (args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : undefined);
const has = (name) => args.includes(`--${name}`);
const fail = (why) => {
  console.error(`make-latest-intel: ${why}`);
  process.exit(1);
};
const maxAgeHours = Number(one("max-age-hours") ?? 12);
const previous = () => {
  try {
    return JSON.parse(readFileSync(one("previous"), "utf8"));
  } catch {
    return undefined; // no usable previous file: publish
  }
};
if (has("check")) {
  console.log(isCurrent(previous(), one("sources-tag"), Date.now(), maxAgeHours) ? "current" : "stale");
  process.exit(0);
}
if (!has("out-dir") || !has("source-dir")) fail("usage: node scripts/make-latest-intel.mjs --source-dir <folder> --out-dir <folder> [--previous latest.json] [--max-age-hours 12]");
const key = process.env.INTEL_SIGNING_KEY;
if (!key || !key.includes("PRIVATE KEY")) fail("INTEL_SIGNING_KEY is not set");

const source = (name) => join(one("source-dir"), name);

const work = mkdtempSync(join(tmpdir(), "vs-intel-"));
try {
  const zips = OSV.map((eco) => source(`${eco}.zip`));
  const advisoryFile = join(work, "advisories.json");
  execFileSync(process.execPath, [fileURLToPath(new URL("./build-advisories.mjs", import.meta.url)), "--out", advisoryFile, ...zips], { stdio: ["ignore", "ignore", "inherit"], maxBuffer: 1 << 26 });
  const db = JSON.parse(readFileSync(advisoryFile, "utf8"));

  const kev = parseKev(readFileSync(source("kev.json"), "utf8"));
  const epss = parseEpss(gunzipSync(readFileSync(source("epss.csv.gz")), { maxOutputLength: 512 * 1024 * 1024 }).toString("utf8"));

  const eol = parseEol(readFileSync(source("eol.json"), "utf8"));

  const campaigns = parseCampaigns(readFileSync(new URL("../campaigns/campaigns.json", import.meta.url), "utf8"));

  const files = new Map();
  for (const [eco, packages] of splitByEcosystem(db)) files.set(`advisories/${eco}.json.gz`, gzipSync(Buffer.from(JSON.stringify({ generated: db.generated, packages })), { level: 9 }));
  files.set("kev.json", Buffer.from(JSON.stringify(kev)));
  files.set("epss.json.gz", gzipSync(Buffer.from(JSON.stringify(epss)), { level: 9 }));

  files.set("eol.json.gz", gzipSync(Buffer.from(JSON.stringify(eol)), { level: 9 }));

  files.set("campaigns.json", Buffer.from(JSON.stringify(campaigns)));

  // A hash of the data alone, so a new timestamp does not count as a change.
  const dataSha256 = createHash("sha256");
  for (const name of [...files.keys()].sort()) dataSha256.update(name).update(createHash("sha256").update(files.get(name)).digest());
  const dataHash = dataSha256.digest("hex");

  const prev = has("previous") ? previous() : undefined;
  // A new source tag is republished even with the same data, or the next run would download everything again.
  if (prev && prev.dataSha256 === dataHash && (!one("sources-tag") || prev.sourcesTag === one("sources-tag")) && Date.now() - Date.parse(prev.generatedAt) < maxAgeHours * 3600000) {
    console.log("unchanged");
    process.exit(0);
  }

  const generatedAt = new Date().toISOString();
  const bundle = packBundle({
    files,
    generatedAt,
    privateKey: key,
    sources: [
      { name: "OSV (Open Source Vulnerabilities)", version: db.generated, license: "CC-BY-4.0 (per record; GitHub Advisory Database CC-BY-4.0)", attribution: "https://osv.dev" },
      { name: "CISA Known Exploited Vulnerabilities Catalog", version: kev.date, license: "US government work, public domain", attribution: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
      { name: "FIRST EPSS", version: epss.date, license: "free to use with attribution", attribution: "https://www.first.org/epss" },
      { name: "VigilSutra campaign list", license: "Apache-2.0", attribution: "https://github.com/shahvatsalofficial/vigilsutra/tree/main/campaigns" },
      { name: "endoflife.date", version: eol.date, license: "MIT", attribution: "https://endoflife.date" }
    ]
  });
  const out = one("out-dir");
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "intel-latest.tar.gz"), bundle);
  const sha256 = createHash("sha256").update(bundle).digest("hex");
  writeFileSync(join(out, "intel-latest.tar.gz.sha256"), `${sha256}  intel-latest.tar.gz\n`);
  writeFileSync(join(out, "latest.json"), JSON.stringify({ generatedAt, sourcesTag: one("sources-tag") || undefined, dataSha256: dataHash, sha256, bytes: bundle.length, ecosystemBytes: ecosystemBytes(files), advisoryDate: db.generated, kevDate: kev.date, epssDate: epss.date, eolDate: eol.date, files: files.size }, null, 2) + "\n");
  console.log(`published ${files.size} files, ${(bundle.length / 1048576).toFixed(1)} MB, dated ${generatedAt}`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
