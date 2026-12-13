/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Hit, Rule, ScannedFile } from "../types.js";

const b = {
  version: "1.0.0",
  category: "supply",
  agent: "SupplyWatch",
  cwe: ["CWE-829"],
    verification: "Re-run `vigilsutra audit` after the manifest change.",
    remediation: "Pin a trusted version from the official registry over HTTPS. Review install scripts before they run."
};

/** What an install script has little reason to do. Running `bun` alone is normal and is not matched. */
const INSTALL_LOADER = /setup_bun\.js|bun_environment\.js|bun\.sh\/install|\.npmrc\b|\.aws[\\/]credentials|\.ssh[\\/]|\.git-credentials|application_default_credentials|\bbase64\s+(?:-d|--decode)\b|\.(?:claude|vscode)[\\/]/i;

function hitAt(file: ScannedFile, needle: string): Hit {
  const idx = file.lines.findIndex((l) => l.includes(needle));
  return { line: idx >= 0 ? idx + 1 : 1, excerpt: idx >= 0 ? file.lines[idx] : needle };
}

export const supplyRules: Rule[] = [
  {
    ...b,
    id: "VS-SUPPLY-001",
    title: "Dependency fetched over an unauthenticated URL",
    severity: "high",
    confidence: "high",
    status: "confirmed",
    description: "A package manifest downloads a dependency with http:// or git://. Those URLs can be changed in transit. No advisory database is consulted.",
    falsePositives: "An internal registry that is only reachable over plain HTTP on a network you trust. Prefer HTTPS anyway.",
    applies: (f) => f.name === "package.json" || f.name === "requirements.txt",
    check: (f) => {
      if (f.name === "requirements.txt") {
        return f.lines.flatMap((line, i) => (/^\s*(?:-i|--index-url|--extra-index-url)\s+http:\/\//i.test(line) || /(?:git\+)?http:\/\/|git:\/\//i.test(line) ? [{ line: i + 1, excerpt: line }] : []));
      }
      return depHits(f, (ver) => /^(?:git\+)?http:\/\//i.test(ver) || /^git:\/\//i.test(ver));
    }
  },
  {
    ...b,
    id: "VS-SUPPLY-002",
    title: "Dependency version is a wildcard",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    description: "A package.json dependency is `*`, `latest`, or empty, so a later install can resolve to a different version. This is not a vulnerability match.",
    falsePositives: "A private tool that regenerates the lockfile in the same change. The lockfile, when present, is what the install actually uses.",
    applies: (f) => f.name === "package.json",
    check: (f) => depHits(f, (ver) => ver === "*" || ver === "latest" || ver === "")
  },
  {
    ...b,
    id: "VS-SUPPLY-003",
    title: "Install script downloads code",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-829"],
    description: "A package.json lifecycle script (preinstall, install, or postinstall) downloads or pipes remote content. The script runs on install. The remote body was not fetched.",
    falsePositives: "A script that downloads a checksum-pinned artifact inside a build you already review.",
    applies: (f) => f.name === "package.json",
    check: (f) => {
      let pkg: { scripts?: Record<string, unknown> };
      try {
        pkg = JSON.parse(f.text) as { scripts?: Record<string, unknown> };
      } catch {
        return [];
      }
      const hits: Hit[] = [];
      for (const key of ["preinstall", "install", "postinstall"]) {
        const script = pkg.scripts?.[key];
        if (typeof script === "string" && /\b(curl|wget|Invoke-WebRequest)\b|https?:\/\//i.test(script)) hits.push(hitAt(f, script.slice(0, 40)));
      }
      return hits;
    }
  },
  {
    ...b,
    id: "VS-SUPPLY-005",
    title: "Install script uses a worm-style loader or reads credential files",
    severity: "high",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-506"],
    description: "A package.json lifecycle script (preinstall, install, or postinstall) bootstraps a second runtime, runs a script from an editor or agent folder, decodes base64, or names a credential file. Self-spreading packages have used these on install. The script was not run.",
    falsePositives: "A build that installs its own pinned runtime, or a private tool that writes a registry setting on install.",
    applies: (f) => f.name === "package.json",
    check: (f) => {
      let scripts: Record<string, unknown> | undefined;
      try {
        scripts = (JSON.parse(f.text) as { scripts?: Record<string, unknown> }).scripts;
      } catch {
        return [];
      }
      return ["preinstall", "install", "postinstall"].flatMap((key) => {
        const script = scripts?.[key];
        return typeof script === "string" && INSTALL_LOADER.test(script) ? [hitAt(f, `"${key}"`)] : [];
      });
    }
  },
  {
    ...b,
    id: "VS-SUPPLY-007",
    title: "Installed package index looks replaced",
    severity: "high",
    confidence: "low",
    status: "potential",
    cwe: ["CWE-506"],
    description: "With `--installed`, a package index.js is either at least 4 MB or one long line of symbols. Attackers have replaced a small index with a large obfuscated file.",
    remediation: "Compare the file with the copy from the registry. Remove the package if they differ.",
    falsePositives: "A package that ships a generated bundle as index.js on purpose.",
    verification: "Re-run `vigilsutra audit --installed` after a clean install from the registry.",
    applies: () => false,
    check: () => []
  },
  {
    ...b,
    id: "VS-SUPPLY-008",
    title: "Dependency was published inside the minimum release age",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-829"],
    description: "The policy sets supply.minReleaseAgeHours, and `.vigilsutra/publish-times.json` says this version was published more recently than that. The file is local. Nothing is downloaded.",
    remediation: "Wait until the release is older than the policy, or pin a version you already reviewed.",
    falsePositives: "A clock skew, or a publish time copied from the wrong ecosystem.",
    verification: "The publish time in the local file is older than the policy allows. Re-run `vigilsutra audit`.",
    applies: () => false,
    check: () => []
  },
  {
    ...b,
    id: "VS-SUPPLY-006",
    title: "Installed package holds a file named by an attack campaign",
    severity: "high",
    confidence: "low",
    status: "potential",
    cwe: ["CWE-506"],
    description: "With `--installed`, a package under node_modules holds a file whose name a campaign in the intel bundle lists. Only the name is compared, not the content.",
    remediation: "Open the file and the campaign reference. If it matches, remove the package and treat secrets on machines that installed it as exposed.",
    falsePositives: "An unrelated file with the same name. Common names such as setup.mjs are weak evidence on their own.",
    verification: "The file is gone from node_modules after a clean install. Re-run `vigilsutra audit --installed`.",
    applies: () => false,
    check: () => []
  },
  {
    ...b,
    id: "VS-EOL-001",
    title: "Runtime, image or framework is past end of life",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-1104"],
    description: "A version named in a manifest, Dockerfile, workflow or infrastructure file belongs to a release cycle whose security support has ended, by the end-of-life data in the intel bundle. Reported only when such a bundle is installed.",
    remediation: "Move to a supported release cycle. `vigilsutra eol` lists every item with its dates.",
    falsePositives: "A vendor or distribution may sell or backport support beyond the public date.",
    verification: "Re-run `vigilsutra audit` after the upgrade.",
    applies: () => false,
    check: () => []
  },
  {
    ...b,
    id: "VS-EOL-002",
    title: "Runtime, image or framework reaches end of life soon",
    severity: "low",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-1104"],
    description: "Security support for the release cycle in use ends within the warning window (90 days, or `eol.warnDays` in the policy). Reported only when an intel bundle with end-of-life data is installed.",
    remediation: "Plan the upgrade before the end date. `vigilsutra eol --ics` exports the dates to a calendar.",
    falsePositives: "A paid or distribution support contract may extend the date.",
    verification: "Re-run `vigilsutra audit` after the upgrade.",
    applies: () => false,
    check: () => []
  },
  {
    ...b,
    id: "VS-EXT-001",
    title: "Result imported from another tool",
    severity: "medium",
    confidence: "low",
    status: "potential",
    cwe: [],
    description: "`vigilsutra ingest` lists a result from a SARIF or Prowler file. The title, severity and note are the other tool's; VigilSutra did not check them.",
    remediation: "Follow the advice of the tool that reported it.",
    falsePositives: "Whatever the other tool reports wrongly.",
    verification: "Run the other tool again and import its new output.",
    applies: () => false,
    check: () => []
  },
  {
    ...b,
    id: "VS-SUPPLY-004",
    version: "2.0.0",
    title: "Dependency version matches a recorded advisory",
    severity: "high",
    confidence: "high",
    status: "potential",
    cwe: ["CWE-1395"],
    description: "A resolved package version falls inside one or more ranges recorded in the advisory database shipped with VigilSutra. The database is a snapshot, not a live feed, and the scan does not call the network. Whether your code reaches the vulnerable part is not checked.",
    remediation: "Upgrade to the fixed version named in the finding, then re-run the audit. If the database has no fix, remove the package or replace it.",
    falsePositives: "An advisory withdrawn after this database was built, or a version the range comparison mis-orders because it is not numeric semver.",
    verification: "The lockfile resolves to a version outside the recorded range. Re-run `vigilsutra audit`.",
    applies: () => false,
    check: () => []
  }
];

function depHits(file: ScannedFile, bad: (version: string) => boolean): Hit[] {
  let pkg: { dependencies?: Record<string, unknown>; devDependencies?: Record<string, unknown>; optionalDependencies?: Record<string, unknown> };
  try {
    pkg = JSON.parse(file.text);
  } catch {
    return [];
  }
  const deps = { ...pkg.dependencies, ...pkg.devDependencies, ...pkg.optionalDependencies };
  const hits: Hit[] = [];
  for (const [name, ver] of Object.entries(deps)) {
    if (typeof ver !== "string" || !bad(ver)) continue;
    hits.push(hitAt(file, `"${name}"`));
  }
  return hits;
}
