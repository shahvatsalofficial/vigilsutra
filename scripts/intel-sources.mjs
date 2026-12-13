/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Turns the public files that the scheduled intel job downloads into the compact files an intel bundle holds.
// No network here: the workflow downloads them and scripts/make-latest-intel.mjs reads them, so these can be tested with small fixtures.

const CVE = /^CVE-\d{4}-\d{4,}$/;

/** CISA's known-exploited catalogue (JSON) as `{date, cves, due, ransomware}`. */
export function parseKev(text) {
  const data = JSON.parse(text);
  if (!Array.isArray(data.vulnerabilities)) throw new Error("the known-exploited file has no vulnerability list");
  const cves = [...new Set(data.vulnerabilities.map((v) => v?.cveID).filter((id) => typeof id === "string" && CVE.test(id)))].sort();
  if (!cves.length) throw new Error("the known-exploited file lists no CVE");
  const date = typeof data.dateReleased === "string" ? data.dateReleased.slice(0, 10) : undefined;
  const listed = new Set(cves);
  const due = {};
  const ransomware = new Set();
  for (const v of data.vulnerabilities) {
    if (!listed.has(v?.cveID)) continue;
    if (typeof v.dueDate === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v.dueDate)) due[v.cveID] = v.dueDate;
    if (v.knownRansomwareCampaignUse === "Known") ransomware.add(v.cveID);
  }
  return { date: date && /^\d{4}-\d{2}-\d{2}$/.test(date) ? date : undefined, cves, due, ransomware: [...ransomware].sort() };
}

/** FIRST's EPSS CSV (`#model_version:...,score_date:...` then `cve,epss,percentile`) as `{date, scores, percentiles}`. */
export function parseEpss(text) {
  const scores = {};
  const percentiles = {};
  let date;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("#")) {
      date = /score_date:(\d{4}-\d{2}-\d{2})/.exec(line)?.[1] ?? date;
      continue;
    }
    const [cve, score, percentile] = line.split(",");
    const n = Number(score);
    if (!CVE.test(cve) || score === "" || !(n >= 0 && n <= 1)) continue;
    scores[cve] = Math.round(n * 100000) / 100000;
    const p = Number(percentile);
    if (percentile && p >= 0 && p <= 1) percentiles[cve] = Math.round(p * 100000) / 100000;
  }
  if (!Object.keys(scores).length) throw new Error("the EPSS file holds no scores");
  return { date, scores, percentiles };
}

/** endoflife.date's full product list (API v1) as `{date, sourceSchema, products}`. */
export function parseEol(text) {
  const data = JSON.parse(text);
  if (!Array.isArray(data.result)) throw new Error("the end-of-life file has no product list");
  const day = (v) => (typeof v === "string" && /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : undefined);
  const products = {};
  for (const p of data.result) {
    if (typeof p?.name !== "string" || !/^[a-z0-9][a-z0-9.+-]*$/.test(p.name) || !Array.isArray(p.releases)) continue;
    const releases = p.releases.flatMap((r) =>
      typeof r?.name === "string" ? [{ name: r.name, codename: typeof r.codename === "string" ? r.codename : undefined, eol: day(r.eolFrom) ?? (r.isEol === true ? true : undefined), eoas: day(r.eoasFrom), latest: typeof r.latest?.name === "string" ? r.latest.name : undefined }] : []
    );
    if (releases.length) products[p.name] = { label: typeof p.label === "string" ? p.label : p.name, releases };
  }
  if (!Object.keys(products).length) throw new Error("the end-of-life file lists no product");
  // The API is still marked beta, so the schema version it sent is kept.
  return { date: day(data.generated_at), sourceSchema: String(data.schema_version ?? ""), products };
}

const ECOSYSTEMS = new Set(["npm", "pypi", "golang", "cargo", "composer", "gem", "maven", "nuget"]);

/** The maintained campaign list. A bad entry stops the job: a silently dropped one would look like protection. */
export function parseCampaigns(text) {
  const data = JSON.parse(text);
  if (!Array.isArray(data.campaigns)) throw new Error("the campaign file has no campaign list");
  const seen = new Set();
  for (const c of data.campaigns) {
    const bad = (why) => {
      throw new Error(`campaign ${String(c?.id)}: ${why}`);
    };
    if (typeof c?.id !== "string" || !/^[\w.-]{1,64}$/.test(c.id) || seen.has(c.id)) bad("needs a unique id of letters, digits, dot, dash or underscore");
    seen.add(c.id);
    if (typeof c.name !== "string" || !c.name) bad("needs a name");
    if (typeof c.reference !== "string" || !c.reference.startsWith("https://")) bad("needs an https reference that shows the evidence");
    if (!Array.isArray(c.packages) || !c.packages.length) bad("needs packages");
    if (c.files !== undefined && (!Array.isArray(c.files) || !c.files.every((f) => typeof f === "string" && /^[\w.-]{1,128}$/.test(f)))) bad("files must be plain file names");
    for (const p of c.packages) {
      if (!ECOSYSTEMS.has(p?.ecosystem) || typeof p.name !== "string" || !p.name) bad("each package needs a known ecosystem and a name");
      if (!Array.isArray(p.versions) || !p.versions.length || !p.versions.every((v) => typeof v === "string" && /^v?\d/.test(v))) bad(`${p.name} needs exact versions`);
    }
  }
  return { campaigns: data.campaigns };
}

/** Splits one advisory table (key `ecosystem\0name`) into one table per ecosystem. */
export function splitByEcosystem(db) {
  const shards = new Map();
  for (const [key, list] of Object.entries(db.packages ?? {})) {
    const ecosystem = key.split("\0")[0];
    if (!/^[a-z0-9.-]+$/.test(ecosystem)) throw new Error(`unexpected ecosystem name: ${ecosystem}`);
    // Collected as pairs: copying a growing object for every one of ~250,000 packages never finishes.
    const pairs = shards.get(ecosystem);
    if (pairs) pairs.push([key, list]);
    else shards.set(ecosystem, [[key, list]]);
  }
  return new Map([...shards].map(([ecosystem, pairs]) => [ecosystem, Object.fromEntries(pairs)]));
}

/** Byte size of each `advisories/<ecosystem>.json.gz` shard. Other bundle files are left out. */
export function ecosystemBytes(files) {
  const out = {};
  for (const [name, buf] of files) {
    const eco = /^advisories\/([a-z0-9.-]+)\.json\.gz$/.exec(name)?.[1];
    if (eco && buf) out[eco] = buf.length;
  }
  return out;
}

/** True when the published bundle was built from sources with these change tags and is younger than the limit. */
export function isCurrent(previous, sourcesTag, now, maxAgeHours) {
  if (!sourcesTag || previous?.sourcesTag !== sourcesTag) return false;
  const age = now - Date.parse(previous.generatedAt);
  return age >= 0 && age < maxAgeHours * 3600000;
}
