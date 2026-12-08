/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { join, resolve } from "node:path";
import { matchAdvisories, openAdvisoryDb, snapshotInfo, type AdvisoryDb } from "./advisories.js";
import type { Component } from "./components.js";
import { stamp } from "./clock.js";
import { loadReport } from "./delta.js";
import { assess, eolOf, type EolData } from "./eol.js";
import { advisoriesOf, campaignsOf, describe, loadInstalled, trustedKeys, type Campaign } from "./intel.js";
import { cleanText } from "./safe-text.js";
import { threatFor, threatOf, type ThreatData } from "./threat-data.js";

/** The data questions are answered from: an installed intel bundle, else the snapshot in the package. */
export interface Knowledge {
  db: AdvisoryDb;
  source: string;
  threat?: ThreatData;
  eol?: EolData;
  campaigns: Campaign[];
}

export function loadKnowledge(noIntel = false): Knowledge {
  const installed = noIntel ? null : loadInstalled(trustedKeys());
  const bundle = installed?.bundle;
  const fromBundle = bundle ? advisoriesOf(bundle) : undefined;
  if (bundle && fromBundle?.size) {
    return { db: fromBundle, source: `intel bundle dated ${describe(bundle).generatedAt.slice(0, 10)}`, threat: threatOf(bundle), eol: eolOf(bundle), campaigns: campaignsOf(bundle) };
  }
  const opened = openAdvisoryDb();
  if (!opened.db) throw new Error(opened.note);
  return { db: opened.db, source: `snapshot shipped with the package, dated ${snapshotInfo(opened.db).generated ?? "unknown"}${installed?.problem ? " (the installed bundle was ignored)" : ""}`, campaigns: [] };
}

const ECOSYSTEMS = new Set(["npm", "pypi", "golang", "cargo", "composer", "gem", "maven", "nuget"]);

export function checkPackage(k: Knowledge, ecosystem: string, name: string, version: string): string {
  const eco = ecosystem.toLowerCase();
  if (!ECOSYSTEMS.has(eco)) throw new Error(`ecosystem must be one of ${[...ECOSYSTEMS].join(", ")}`);
  if (!name || !/^v?\d/.test(version)) throw new Error("a package name and an exact version are needed");
  if (eco === "maven" && !name.includes(":")) throw new Error("maven names are group:artifact, such as org.apache.logging.log4j:log4j-core");
  const component: Component = { ecosystem: eco as Component["ecosystem"], name, version: version.replace(/^v/, ""), path: "" };
  const matches = matchAdvisories([component], k.db);
  const subject = `${cleanText(name, 120)}@${cleanText(version, 40)} (${eco})`;
  const tail = `Data: ${k.source}.`;
  if (!matches.length) return `No recorded advisory matches ${subject}. This is not proof that it is safe: new reports lag attacks. ${tail}`;
  const lines = matches.slice(0, 30).map((m) => {
    const risk = k.threat ? threatFor([m.advisory], k.threat) : undefined;
    const bad = /^(MAL|CAMPAIGN)-/.test(m.advisory.id);
    return `- ${cleanText(m.advisory.id, 60)} ${bad ? "MALICIOUS PACKAGE" : m.advisory.severity}${m.advisory.fixed ? `, fixed in ${cleanText(m.advisory.fixed, 40)}` : ""}${risk?.exploited ? `, known exploited${risk.kevDue ? ` (due ${risk.kevDue})` : ""}` : ""}${risk?.epss !== undefined ? `, exploit probability ${(risk.epss * 100).toFixed(1)}%` : ""}`;
  });
  return [`${matches.length} recorded advisor${matches.length === 1 ? "y matches" : "ies match"} ${subject}:`, ...lines, ...(matches.length > 30 ? [`- and ${matches.length - 30} more`] : []), tail].join("\n");
}

export function lookupId(k: Knowledge, id: string): string {
  const wanted = id.trim().toUpperCase();
  if (!/^[A-Z]{2,12}-[A-Z0-9-]{3,60}$/.test(wanted)) throw new Error("give an advisory id such as CVE-2021-44228, GHSA-… or MAL-…");
  const hits: string[] = [];
  let total = 0;
  let aliased = false;
  for (const [key, advisories] of k.db) {
    for (const a of advisories) {
      aliased ||= !!a.aliases?.length;
      if (a.id.toUpperCase() !== wanted && !a.aliases?.some((x) => x.toUpperCase() === wanted)) continue;
      total++;
      if (hits.length < 30) {
        const [eco, name] = key.split("\0");
        hits.push(`- ${eco} ${cleanText(name, 120)}: from ${cleanText(a.introduced, 40)}${a.fixed ? `, fixed in ${cleanText(a.fixed, 40)}` : a.lastAffected ? `, up to ${cleanText(a.lastAffected, 40)}` : ", no fix recorded"} (${a.severity}, ${cleanText(a.id, 60)})`);
      }
    }
  }
  const threat: string[] = [];
  if (k.threat?.kev.has(wanted)) threat.push(`On the known-exploited list${k.threat.due.get(wanted) ? `, remediation due ${k.threat.due.get(wanted)}` : ""}.`);
  const score = k.threat?.epss.get(wanted);
  if (score !== undefined) threat.push(`Exploit probability ${(score * 100).toFixed(1)}%.`);
  const noCve = wanted.startsWith("CVE-") && !aliased ? ["This data records no CVE aliases, so a CVE id cannot be matched to packages: try the GHSA id, or import a current intel bundle."] : [];
  if (!total) return [`No package advisory in the data names ${wanted}.`, ...noCve, ...threat, `Data: ${k.source}.`].join("\n");
  return [`${wanted} covers ${total} package range(s):`, ...hits, ...(total > hits.length ? [`- and ${total - hits.length} more`] : []), ...threat, `Data: ${k.source}.`].join("\n");
}

/** `cpe:2.3:a:vendor:product:version`. Package advisories are not indexed by CPE. */
export function checkComponent(k: Knowledge, cpe: string): string {
  const raw = cpe.trim().toLowerCase();
  if (raw.length > 200 || /[\u0000-\u001f\u007f]/.test(raw)) throw new Error("cpe must be one CPE 2.3 string of at most 200 characters");
  const match = /^cpe:2\.3:([aho*]):([a-z0-9._-]{1,64}):([a-z0-9._-]{1,64}):([a-z0-9._*+-]{1,64})(?::[a-z0-9._*+-]{0,32}){0,8}$/.exec(raw);
  if (!match) throw new Error("cpe must look like cpe:2.3:a:vendor:product:version");
  const subject = cleanText(`${match[1]}:${match[2]}:${match[3]}:${match[4]}`, 160);
  if (match[4] === "*" || match[4] === "-") return `CPE ${subject} has no exact version, so it cannot be matched. Data: ${k.source}.`;
  const slug = match[3] === "node.js" ? "nodejs" : match[3];
  return [`CPE ${subject} is not a package name. Package advisories are matched by ecosystem and name, not by CPE.`, checkEol(k, slug, match[4])].join("\n");
}

export function checkEol(k: Knowledge, product: string, version: string): string {
  if (!k.eol) return `No end-of-life data: import an intel bundle that has it (vigilsutra intel import). Data: ${k.source}.`;
  const slug = product.toLowerCase().trim();
  const [r] = assess([{ kind: "runtime", name: slug, version: version.replace(/^v/, ""), product: slug, file: "" }], k.eol, stamp());
  const subject = `${cleanText(product, 60)} ${cleanText(version, 40)}`;
  if (r.state === "unknown") return `Unknown: ${cleanText(r.why, 160)}. Data: ${k.source}.`;
  const when = r.eolFrom ? ` ${r.state === "eol" ? "since" : "until"} ${r.eolFrom}` : "";
  return `${subject}: ${r.state === "eol" ? "END OF LIFE" : r.state === "ending" ? "ENDING" : "supported"}${when}${r.securityOnly ? " (security fixes only)" : ""}. Data: ${k.source}, from endoflife.date.`;
}

export function campaignText(k: Knowledge): string {
  if (!k.campaigns.length) return `No attack campaigns are listed. Data: ${k.source}.`;
  return [...k.campaigns.slice(0, 50).map((c) => `- ${cleanText(c.id, 64)}: ${cleanText(c.name, 120)}, ${c.packages.length} package(s), ${cleanText(c.reference, 200)}`), `Data: ${k.source}.`].join("\n");
}

const reportOf = (project: string) => loadReport(join(resolve(project), "vigilsutra-report", "results.json"));

export function projectStatus(project: string): string {
  const r = reportOf(project);
  const s = r.summary.bySeverity;
  return [
    `Last report: ${cleanText(r.generatedAt, 30)}, ${r.summary.total} finding(s): ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low, ${s.info} info.${r.scope.truncated ? " The scan was incomplete." : ""}`,
    ...r.findings.slice(0, 15).map((f) => `- ${f.severity} ${f.ruleId} ${cleanText(f.path, 160)}:${f.startLine} ${cleanText(f.title, 160)} [${f.fingerprint.slice(0, 12)}]`)
  ].join("\n");
}

export function explainFingerprint(project: string, fingerprint: string): string {
  if (!/^[0-9a-f]{8,32}$/i.test(fingerprint)) throw new Error("a fingerprint is 8 to 32 hexadecimal characters");
  const matches = reportOf(project).findings.filter((f) => f.fingerprint.startsWith(fingerprint.toLowerCase()));
  if (matches.length !== 1) throw new Error(matches.length ? "more than one finding starts with that" : "no finding in the last report starts with that");
  const f = matches[0];
  return [`${f.ruleId} ${f.severity}: ${cleanText(f.title, 160)}`, `Place: ${cleanText(f.path, 200)}:${f.startLine}`, `Note: ${cleanText(f.note, 600)}`, `Fix: ${cleanText(f.remediation, 600)}`, `Verify: ${cleanText(f.verification, 400)}`].join("\n");
}

/** `is axios 1.14.1 safe?`, `axios@1.14.1`, `CVE-2021-44228` or `eol nodejs 18`. No language model is involved. */
export function answer(k: Knowledge, question: string, ecosystem = "npm"): string {
  const q = question.trim().replace(/\?+$/, "");
  const id = /\b((?:CVE|GHSA|MAL|CAMPAIGN|PYSEC|GO|RUSTSEC)-[\w-]+)\b/i.exec(q);
  if (id) return lookupId(k, id[1]);
  const life = /\b(?:eol|end of life)\s+(?:of\s+)?([a-z][a-z0-9.+-]*)\s+v?(\d[\w.]*)/i.exec(q);
  if (life) return checkEol(k, life[1], life[2]);
  const pkg = /(@?[\w][\w./:-]*?)(?:@|\s+(?:version\s+)?|==)v?(\d+\.\d[\w.+-]*)/i.exec(q.startsWith("@") ? q : q.replace(/^(is|check|about)\s+/i, ""));
  if (pkg) return checkPackage(k, ecosystem, pkg[1], pkg[2]);
  throw new Error('ask about a package and version ("is axios 1.14.1 safe"), an advisory id, or "eol nodejs 18"');
}
