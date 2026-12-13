/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { cmp, matchAdvisories, normalise, type AdvisoryDb, type AdvisoryMatch } from "./advisories.js";
import type { Component } from "./components.js";
import { threatFor, type ThreatData } from "./threat-data.js";
import { SEVERITY_ORDER, type DependencyInfo, type Severity } from "./types.js";

export interface PackageMatch {
  component: Component;
  severity: Severity;
  info: DependencyInfo;
}

/** The chain of direct dependency to package, shortest first, where the lockfile records who requires whom. */
function paths(components: Component[]): Map<string, string[]> {
  const key = (ecosystem: string, id: string): string => `${ecosystem}\0${id}`;
  const byKey = new Map(components.map((c) => [key(c.ecosystem, `${c.name}@${c.version}`), c]));
  const found = new Map<string, string[]>();
  const queue = components.filter((c) => c.direct).map((c) => ({ c, chain: [] as string[] }));
  for (const { c, chain } of queue) {
    const id = `${c.name}@${c.version}`;
    for (const need of c.requires ?? []) {
      const next = byKey.get(key(c.ecosystem, need));
      const at = key(c.ecosystem, need);
      if (!next || next.direct || found.has(at)) continue;
      found.set(at, [...chain, id]);
      queue.push({ c: next, chain: [...chain, id] });
    }
  }
  return found;
}

/** The lowest recorded fix that no advisory for this package covers, or undefined when there is none. */
function fixFor(c: Component, first: AdvisoryMatch[], db: AdvisoryDb): string | undefined {
  const order = (a: string, b: string): number => cmp(normalise(a, c.ecosystem), normalise(b, c.ecosystem));
  let candidate: string | undefined;
  // Each step moves to a higher version, so this ends; the limit guards against odd version strings.
  for (let open = first, step = 0; step < 20; step++) {
    if (open.some((m) => !m.advisory.fixed)) return undefined;
    const next = open.map((m) => m.advisory.fixed!).sort(order).at(-1)!;
    if (candidate !== undefined && order(next, candidate) <= 0) return undefined;
    candidate = next;
    open = matchAdvisories([{ ...c, version: candidate }], db);
    if (!open.length) return candidate;
  }
  return undefined;
}

/** OpenSSF malicious-package reports and the curated campaign list: the package itself is the attack. */
const MALICIOUS = /^(MAL|CAMPAIGN)-/;

/** One entry per package version, with every advisory that covers it. */
export function packageMatches(components: Component[], db: AdvisoryDb, threat?: ThreatData): PackageMatch[] {
  const chains = paths(components);
  return components.flatMap((component) => {
    const matches = matchAdvisories([component], db);
    if (!matches.length) return [];
    const withdrawnOnly = matches.every((m) => m.advisory.withdrawn);
    const live = withdrawnOnly ? matches : matches.filter((m) => !m.advisory.withdrawn);
    const ids = [...new Set(live.map((m) => m.advisory.id))].sort();
    const worst = Math.max(...live.map((m) => SEVERITY_ORDER.indexOf(m.advisory.severity)));
    const devOnly = component.scope === "excluded";
    const malicious = !withdrawnOnly && ids.some((id) => MALICIOUS.test(id));
    // Development tools do not ship, so their findings rank one level lower. Malware runs wherever it is installed.
    // A publisher retraction is kept and shown, but it is not an active malicious package.
    const severity: Severity = withdrawnOnly ? "info" : malicious ? "critical" : SEVERITY_ORDER[devOnly ? Math.max(Math.min(worst, 1), worst - 1) : worst];
    const fixedIn = fixFor(component, matches, db);
    const risk = threat ? threatFor(matches.map((m) => m.advisory), threat) : undefined;
    const chain = chains.get(`${component.ecosystem}\0${component.name}@${component.version}`);
    return [
      {
        component,
        severity,
        info: {
          ecosystem: component.ecosystem,
          name: component.name,
          version: component.version,
          advisories: matches.map((m) => ({ id: m.advisory.id, severity: MALICIOUS.test(m.advisory.id) ? ("critical" as const) : m.advisory.severity, ...(m.advisory.fixed ? { fixed: m.advisory.fixed } : {}), ...(m.advisory.aliases?.length ? { aliases: m.advisory.aliases } : {}) })),
          ids,
          ...(malicious ? { malicious: true } : {}),
          ...(withdrawnOnly ? { withdrawn: true } : {}),
          ...(risk?.exploited ? { exploited: true } : {}),
          ...(risk?.epss !== undefined ? { epss: risk.epss } : {}),
          ...(risk?.percentile !== undefined ? { epssPercentile: risk.percentile } : {}),
          ...(risk?.kevDue ? { kevDue: risk.kevDue } : {}),
          ...(risk?.ransomware ? { ransomware: true } : {}),
          ...(fixedIn ? { fixedIn } : {}),
          ...(component.direct ? { direct: true } : {}),
          ...(devOnly ? { devOnly: true } : {}),
          ...(chain ? { introducedBy: chain } : {})
        }
      }
    ];
  });
}

export function packageNote({ info }: PackageMatch): string {
  const count = `${info.ids.length} recorded advisor${info.ids.length === 1 ? "y" : "ies"}.`;
  const fix = info.withdrawn
    ? "Withdrawn by the publisher. Confidence is low, and it is not treated as an active malicious package."
    : info.malicious
      ? "Reported as malicious: remove it, and treat secrets on any machine that installed it as exposed."
      : info.fixedIn ? `All are fixed in ${info.fixedIn}.` : "No single recorded version fixes all of them.";
  const listed = info.exploited ? `On the known-exploited list${info.kevDue ? `, remediation due ${info.kevDue}` : ""}${info.ransomware ? ", used by ransomware" : ""}.` : "";
  const rank = info.epssPercentile !== undefined ? ` (percentile ${Math.floor(info.epssPercentile * 100)})` : "";
  const use = [listed, info.epss !== undefined ? `Exploit probability ${(info.epss * 100).toFixed(1)}%${rank}.` : "", info.devOnly ? "Development dependency only." : "", info.direct ? "Direct dependency." : "", info.introducedBy ? `Introduced by ${info.introducedBy.join(" > ")}.` : ""];
  return [count, fix, ...use].filter(Boolean).join(" ");
}
