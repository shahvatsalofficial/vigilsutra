// Run by the scheduled "intel" workflow, never by the scanner. Downloads public vulnerability data, builds one
// signed intel bundle and writes it with a small latest.json. The signing key comes from the INTEL_SIGNING_KEY
// environment variable and is never printed.
//
//   node scripts/fetch-intel.mjs --out-dir intel-out [--previous latest.json] [--max-age-hours 12]
//
// Exit 0 with "unchanged" printed, and nothing written, when the data is the same as in --previous and that
// bundle is younger than --max-age-hours, so the job does not publish identical files every hour.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { packBundle } from "./intel-pack.mjs";
import { parseEpss, parseKev, splitByEcosystem } from "./intel-sources.mjs";

const OSV = ["npm", "PyPI", "Go", "crates.io", "Packagist", "RubyGems", "Maven", "NuGet"];
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz";

const args = process.argv.slice(2);
const one = (name) => args[args.indexOf(`--${name}`) + 1];
const has = (name) => args.includes(`--${name}`);
const fail = (why) => {
  console.error(`fetch-intel: ${why}`);
  process.exit(1);
};
if (!has("out-dir")) fail("usage: node scripts/fetch-intel.mjs --out-dir <folder> [--previous latest.json] [--max-age-hours 12]");
const key = process.env.INTEL_SIGNING_KEY;
if (!key || !key.includes("PRIVATE KEY")) fail("INTEL_SIGNING_KEY is not set");

async function download(url, what) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { headers: { "user-agent": "vigilsutra-intel-job" }, signal: AbortSignal.timeout(10 * 60 * 1000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return Buffer.from(await res.arrayBuffer());
    } catch (e) {
      if (attempt >= 3) fail(`${what}: ${e.message}`);
      await new Promise((r) => setTimeout(r, attempt * 10000));
    }
  }
}

const work = mkdtempSync(join(tmpdir(), "vs-intel-"));
try {
  const zips = [];
  for (const eco of OSV) {
    const file = join(work, `${eco}.zip`);
    writeFileSync(file, await download(`https://osv-vulnerabilities.storage.googleapis.com/${eco}/all.zip`, `OSV ${eco}`));
    zips.push(file);
  }
  const advisoryFile = join(work, "advisories.json");
  execFileSync(process.execPath, ["scripts/build-advisories.mjs", "--out", advisoryFile, ...zips], { stdio: ["ignore", "ignore", "inherit"], maxBuffer: 1 << 26 });
  const db = JSON.parse(readFileSync(advisoryFile, "utf8"));

  const kev = parseKev((await download(KEV_URL, "CISA KEV")).toString("utf8"));
  const epss = parseEpss(gunzipSync(await download(EPSS_URL, "EPSS")).toString("utf8"));

  const files = new Map();
  for (const [eco, packages] of splitByEcosystem(db)) files.set(`advisories/${eco}.json.gz`, gzipSync(Buffer.from(JSON.stringify({ generated: db.generated, packages })), { level: 9 }));
  files.set("kev.json", Buffer.from(JSON.stringify(kev)));
  files.set("epss.json.gz", gzipSync(Buffer.from(JSON.stringify(epss)), { level: 9 }));

  // A hash of the data alone, so a new timestamp does not count as a change.
  const dataSha256 = createHash("sha256");
  for (const name of [...files.keys()].sort()) dataSha256.update(name).update(createHash("sha256").update(files.get(name)).digest());
  const dataHash = dataSha256.digest("hex");

  const maxAge = Number(one("max-age-hours") ?? 12) * 3600000;
  if (has("previous")) {
    try {
      const prev = JSON.parse(readFileSync(one("previous"), "utf8"));
      if (prev.dataSha256 === dataHash && Date.now() - Date.parse(prev.generatedAt) < maxAge) {
        console.log("unchanged");
        process.exit(0);
      }
    } catch {
      /* no usable previous file: publish */
    }
  }

  const generatedAt = new Date().toISOString();
  const bundle = packBundle({
    files,
    generatedAt,
    privateKey: key,
    sources: [
      { name: "OSV (Open Source Vulnerabilities)", version: db.generated, license: "CC-BY-4.0 (per record; GitHub Advisory Database CC-BY-4.0)", attribution: "https://osv.dev" },
      { name: "CISA Known Exploited Vulnerabilities Catalog", version: kev.date, license: "US government work, public domain", attribution: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
      { name: "FIRST EPSS", version: epss.date, license: "free to use with attribution", attribution: "https://www.first.org/epss" }
    ]
  });
  const out = one("out-dir");
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "intel-latest.tar.gz"), bundle);
  const sha256 = createHash("sha256").update(bundle).digest("hex");
  writeFileSync(join(out, "intel-latest.tar.gz.sha256"), `${sha256}  intel-latest.tar.gz\n`);
  writeFileSync(join(out, "latest.json"), JSON.stringify({ generatedAt, dataSha256: dataHash, sha256, bytes: bundle.length, advisoryDate: db.generated, kevDate: kev.date, epssDate: epss.date, files: files.size }, null, 2) + "\n");
  console.log(`published ${files.size} files, ${(bundle.length / 1048576).toFixed(1)} MB, dated ${generatedAt}`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
