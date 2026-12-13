#!/usr/bin/env node

/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { audit, contentKey, exceeds, threatGate, VERSION } from "./engine.js";
import { loadPolicy } from "./policy.js";
import { render, FORMATS, type Format } from "./reporters/index.js";
import { ALL_RULES, findRule, maturityOf, referencesOf, RULES_VERSION } from "./rules/index.js";
import { ADAPTERS, PACKAGE_ROOT, installAdapter, planAdapter, uninstallAdapter, type AdapterName } from "./adapters.js";
import { locateGit } from "./git-objects.js";
import { cycloneDx, projectIdentity, readComponents } from "./components.js";
import { applyFixes, planFixes } from "./fix.js";
import { closest } from "./suggest.js";
import { loadCustomRules, testCustomRules } from "./custom-rules.js";
import { annotations } from "./reporters/annotations.js";
import { THEMES, type Theme } from "./reporters/rich.js";
import { defaultAdvisoryPath, loadAdvisoryDb, snapshotInfo } from "./advisories.js";
import { verifyFile } from "./verify-file.js";
import { refuseLinks } from "./safe-path.js";
import { deltaText, diffReports, loadReport, prComment, reportUrl } from "./delta.js";
import { triage } from "./triage.js";
import { stamp } from "./clock.js";
import { readStack, stackComponents, type Stack } from "./stack.js";
import { assess, eolCalendar, eolOf, type EolResult } from "./eol.js";
import { campaignsOf, describe, exportBundle, importBundle, installedFile, intelDir, loadInstalled, parseAge, readBundle, trustKey, trustedKeys } from "./intel.js";
import { readRegular } from "./read-regular.js";
import { archiveCheck, publishCheck, publishFails, publishText } from "./publish.js";
import { SEVERITY_ORDER, type ScanResult, type Severity } from "./types.js";
import type { Finding } from "./types.js";
import { disclosureText, exposureFor, exposureText, remoteOf } from "./exposure.js";
import { ingest, INGEST_TYPES, mergeScan, type IngestType } from "./ingest.js";
import { briefText, bulletinsFor, componentsFromSbom, makeBrief, readState } from "./brief.js";
import { pwned } from "./pwned.js";
import { readVex, vexSkeleton } from "./vex.js";
import { guessType, importConfig, importReport, IMPORT_TYPES, policyText, type ImportType } from "./import.js";
import { answer, loadKnowledge } from "./lookup.js";
import { serve } from "./mcp.js";
import { serveLsp } from "./lsp.js";
import { createGitCache, gitTracks } from "./git-index.js";
import { imageSbom, scanImage } from "./image.js";
import { buildEvidence, frameworks, verifyBundle, writeBundle } from "./evidence.js";

const HELP = `VigilSutra AI ${VERSION} - offline, read-only security & privacy auditor. Created by Vatsal Shah (https://shahvatsal.com).

Usage: vigilsutra <command> [options]

Commands:
  audit [path]            Scan a project (default: .). Read-only; no network; no code execution.
      --format <f>        text (default) | json | markdown | sarif | html | csv | junit | gitlab | codeclimate | pr-comment
      --report-url <url>  With --format pr-comment, link to the full report (https only)
      --out <file>        Write the report to a file instead of stdout
      --fail-on <sev>     Exit 1 if any finding is at/above critical|high|medium|low|info
      --theme <name>      HTML report theme: auto (default) | light | dark | mix
      --ignore-dev        With --fail-on, do not fail on development-only dependencies
      --stable-only       With --fail-on, do not fail on findings of beta rules
      --baseline <file>   Suppress findings whose fingerprints are in this baseline
      --policy <file>     Use this policy file instead of the project's .vigilsutra.yml
      --no-policy         Ignore the project's .vigilsutra.yml (use when auditing code you do not own)
      --report            Write report.md and report.html (also results.json and results.sarif) to ./vigilsutra-report/. This is the default.
      --report-dir <dir>  Same, into <dir>
      --no-report         Do not write those files
      --no-history        Do not read git objects for secrets that were removed from the worktree
      --since <rev>       Scan only worktree files that differ from this git revision (skips history)
      --staged            Scan the git index (what a commit would record) instead of the worktree
      --local             Also read untracked .env files and mark findings that are not committed
      --installed         Also check install scripts and campaign file names under node_modules
      --authors           Add commit author name and subject to Git history findings
      --no-advisories     Do not match the shipped advisory snapshot
      --advisories <file> Match this advisory snapshot instead of the shipped one
      --no-intel          Ignore an installed intel bundle; use the snapshot shipped with the package
      --fail-on-kev       Exit 1 if a dependency has an advisory on the known-exploited list (needs an intel bundle with kev.json)
      --fail-on-eol       Exit 1 if something is past end of life (VS-EOL-001); needs eol.json in the bundle
      --fail-on-overdue-kev  Exit 1 if a known-exploited advisory is past CISA's remediation date
      --min-epss <0-1>    Exit 1 if a dependency has an exploit-probability score at or above this (needs epss.json in the bundle)
      --max-intel-age <n> Exit 3 if the advisory data is older than n hours, days or weeks (72h, 3d, 2w)
      --vex <file>        Leave out package findings that an OpenVEX or CycloneDX VEX file marks not affected
      --no-color          Plain output (also honours NO_COLOR)
      --rules <path>      Also apply custom rules from a .yml or .json file, or a folder of them (never read from the project on its own)
      --annotate          Also print GitHub Actions annotations; use with --out
      --include-suppressed  Add baselined and waived findings to SARIF as suppressed results
      --quiet             Print only the summary line
      --verbose           Also print scope notes and timing
      --debug             On failure print the stack; after a scan print diagnostics without paths or code
  report [path]           Same scan as audit. Always writes report.md and report.html (plus JSON and SARIF)
  sbom [path]             Write a CycloneDX 1.6 JSON SBOM of pinned dependencies
      --out <file>        Write the SBOM to a file instead of stdout
  fix [path]              Show deterministic safe edits (dry-run). Secrets are never rewritten
      --apply             Write those edits
  baseline [path] --out <file>   Record current findings as an accepted baseline
      --prune             Drop entries that no longer match; add nothing new
  verify [path] --previous <results.json>   Re-scan and compare with an earlier JSON result
  diff <base.json> <head.json>  Compare two JSON reports: new, fixed and unchanged findings
      --fail-on <sev>     Exit 1 only if a NEW finding is at/above this severity
      --format <f>        text (default) | json | pr-comment
      --report-url <url>  With pr-comment, link to the full report
      --out <file>        Write to a file instead of stdout
  triage [path] --owner <name>  Decide finding by finding: accept, waive, false positive or fix
      --baseline <file>   Accepted findings go here (default .vigilsutra-baseline.json)
      --days <n>          Usual life of a waiver in days (default 90, at most 365)
  exposure <fingerprint|RULE-ID> [path]  What to do about one exposed credential: revoke, investigate, remove
      --previous <file>   Report that holds the fingerprint (default vigilsutra-report/results.json)
      --disclose          Print a private note to send the credential's owner; it never includes the value
      --format <f>        text (default) or json
  ingest <file> --type <t>  Judge an export you already have: tfplan, k8s, helm, sarif, prowler, scoutsuite or steampipe
      --with-audit        Also audit the folder that holds the file, and drop ingest rows already found
      --format <f>        Any audit format; --out <file> writes it to a file
      --fail-on <sev>     Exit 1 if any finding is at/above this severity
  image <image.tar>       Check a "docker save" file offline: secrets per layer, root user, language packages
      --format <f>        Any audit format; --out <file> writes it to a file
      --sbom <file>       Also write a CycloneDX SBOM with distribution and language packages
      --fail-on <sev>     Exit 1 if any finding is at/above this severity; exit 3 if not all of it was read
      --no-intel          Use the advisory snapshot shipped with the package
  brief [path]            What is new or worse since the last run, from a local history file
      --notify-url <url>  POST finding counts only. Off unless you set this
  watch [path]            Same comparison as brief. One run unless you set a repeat
      --every <minutes>   From 1 to 1440. Without --max-runs, one run and a note to use cron
      --max-runs <n>      Stop after n runs (1 to 100)
  pwned <range-file>      Hash stdin locally and look it up in a file you supply. The value is not printed
  watch-org <org>         List public repository names. Needs GITHUB_TOKEN. Uses the network
      --state <file>      History file (default <path>/.vigilsutra/brief.json)
      --inventory-from <sbom.json>  Check the packages of a CycloneDX SBOM instead of scanning the project
      --fail-on <sev>     Exit 1 only if something new or worse is at/above this severity
      --format <f>        text (default) or json
  vex <results.json>      Write an OpenVEX file listing each package advisory as under investigation
      --author <name>     Author recorded in the file; --out <file> writes it to a file
  import <file>           Carry over a Gitleaks .toml, detect-secrets baseline or TruffleHog config, and list what could not be
      --type <t>          gitleaks, detect-secrets or trufflehog (guessed from the file when left out)
      --policy-out <file> Write the ignore list as a new policy file (never overwrites)
      --rules-out <file>  Write imported rules as a new --rules file (never overwrites)
  ask <question>          "is axios 1.14.1 safe", a CVE or GHSA id, or "eol nodejs 18"; local data only
      --ecosystem <e>     npm (default), pypi, golang, cargo, composer, gem, maven or nuget
  mcp [path]              Serve those answers to an assistant over standard input and output (read-only)
  evidence [path] --framework <f>  Write a dated evidence bundle: soc2, iso27001 or pci. Not a certification
      --out <dir>         New or empty folder (default ./vigilsutra-evidence/<framework>-<date>)
      --state <file>      Brief history for ages and time to fix (default <path>/.vigilsutra/brief.json)
      --sign-key <file>   Sign the checksums with your Ed25519 private key
      --fail-on-overdue   Exit 1 if a finding is open longer than the policy's sla.<severity> days
  evidence verify <dir> [--public-key <file>]  Check that a bundle was not changed
  lsp [path]              Language Server over standard input and output: findings while you edit
  rules list              List implemented rules
      --maturity <m>      Only stable or beta rules
  rules test <path>       Run the examples in custom rule files and check for slow patterns
  explain <RULE-ID>       Show rule details, fix and false-positive notes
  explain <fingerprint>   Explain one finding from vigilsutra-report/results.json or --previous <file>
  doctor                  Environment and offline-readiness check
      --prove-offline     Audit [path] with network and process calls blocked, and report any attempt
  completion <shell>      Print a completion script for bash, zsh, fish or powershell
  publish-check [path]    Check what would be published for secrets and files that should not ship
      --target <t>        npm (default) | docker build context
      --archive <file>    Check a built package instead: wheel, sdist, npm tarball, zip or tar
      --format json       Machine readable result
  waivers [path]          List waivers with owner, reason and days left
  stack [path]            What the project runs on: runtimes, images, services, actions, frameworks, packages
      --format <f>        table (default), json or cyclonedx; --out <file> writes it to a file
  eol [path]              Which of those are past or near end of life (needs an intel bundle with eol.json)
      --format <f>        table (default) or json
      --warn-days <n>     Warn when support ends within n days (default 90)
      --fail-on-eol       Exit 1 if something is past end of life; exit 3 without lifecycle data
      --ics <file>        Write the end dates as a calendar file
  intel status            Date, age, key and sources of the installed intel bundle
  intel campaigns         Attack campaigns listed in the installed bundle
  intel import <bundle>   Check a signed bundle you obtained yourself and install it
      --allow-older       Replace the installed bundle with an older one
  intel verify <bundle>   Check a bundle without installing it
  intel export <file>     Copy the installed bundle for another machine
  intel trust <key.pem>   Trust one more Ed25519 public key for bundles
  intel sync <dir-or-url> Build a snapshot from local OSV zips, or download one https URL. Uses the network only for an https URL
      --out <file>        Where to write the snapshot. Pass ecosystem names after the directory to keep only those
  advisories status [file]      Date, age and ecosystems of an advisory snapshot
  advisories verify <file>      Check a snapshot you obtained yourself; nothing is downloaded
      --sha256 <hex>      Expected SHA-256 of the file
      --signature <file>  Detached Ed25519 signature, with --public-key <file>
      --public-key <file> Public key in PEM form
  verify-install <file>   Check a downloaded release file against SHA256SUMS; nothing is downloaded
      --sums <file>       The SHA256SUMS file from the same release (default: SHA256SUMS next to the file)
  init [path]             Create .vigilsutra.yml if absent (never overwrites)
      --hook              Also install templates/pre-commit as .git/hooks/pre-commit if that hook is absent
  adapters list           Show adapter status
  adapters install <claude|cursor|codex|gemini|copilot> [--project <dir>] [--dry-run] [--force]
  adapters uninstall <claude|cursor|codex|gemini|copilot> [--project <dir>]
  --help, --version

Exit codes: 0 ok | 1 findings at/above --fail-on | 2 usage error | 3 incomplete scan with --fail-on | 4 internal error
Run "vigilsutra help <command>" for one command with examples. Colour follows NO_COLOR and FORCE_COLOR.
`;

interface Args {
  pos: string[];
  flags: Map<string, string | true>;
}

const COMMANDS = ["audit", "report", "sbom", "fix", "baseline", "verify", "diff", "triage", "intel", "stack", "eol", "exposure", "ingest", "image", "brief", "watch", "pwned", "watch-org", "vex", "import", "ask", "mcp", "lsp", "evidence", "rules", "explain", "doctor", "publish-check", "init", "adapters", "completion", "waivers", "advisories", "verify-install"];

const VALUE_FLAGS = new Set(["format", "out", "fail-on", "baseline", "previous", "project", "policy", "report-dir", "since", "advisories", "rules", "target", "maturity", "theme", "archive", "sha256", "signature", "public-key", "owner", "days", "report-url", "max-intel-age", "min-epss", "ics", "warn-days", "type", "state", "inventory-from", "vex", "author", "ecosystem", "framework", "sign-key", "sbom", "policy-out", "rules-out", "sums", "every", "max-runs", "notify-url"]);

const BOOL_FLAGS = new Set(["help", "report", "no-report", "no-policy", "no-history", "staged", "no-advisories", "no-color", "apply", "hook", "force", "dry-run", "annotate", "local", "authors", "prune", "include-suppressed", "ignore-dev", "prove-offline", "stable-only", "no-intel", "allow-older", "fail-on-kev", "fail-on-overdue-kev", "fail-on-eol", "installed", "disclose", "fail-on-overdue", "quiet", "verbose", "debug", "with-audit"]);

function parse(argv: string[]): Args {
  const pos: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("-") && a.length > 1) {
      const eq = a.indexOf("=");
      const name = eq < 0 ? a : a.slice(0, eq);
      const k = name === "-h" ? "help" : name.slice(2);
      // A mistyped flag must stop the run: ignoring it could silently disable a CI gate.
      if (name !== "-h" && (!name.startsWith("--") || !(VALUE_FLAGS.has(k) || BOOL_FLAGS.has(k)))) {
        const near = closest(k, [...VALUE_FLAGS, ...BOOL_FLAGS]);
        throw new Error(`unknown option "${name}".${near ? ` Did you mean --${near}?` : ""} Run: vigilsutra --help`);
      }
      if (VALUE_FLAGS.has(k)) {
        const v = eq < 0 ? argv[++i] : a.slice(eq + 1);
        if (!v || (eq < 0 && v.startsWith("--"))) throw new Error(`--${k} needs a value`);
        flags.set(k, v);
      } else {
        if (eq >= 0) throw new Error(`${name} does not take a value`);
        flags.set(k, true);
      }
    } else pos.push(a);
  }
  return { pos, flags };
}

/** A completion script for the given shell, built from the command and option lists. */
function completion(shell: string): string | null {
  const words = [...COMMANDS, ...[...VALUE_FLAGS, ...BOOL_FLAGS].map((f) => `--${f}`)].join(" ");
  if (shell === "bash") return `complete -o default -W "${words}" vigilsutra\n`;
  if (shell === "zsh") return `autoload -U +X bashcompinit && bashcompinit\ncomplete -o default -W "${words}" vigilsutra\n`;
  if (shell === "fish")
    return [...COMMANDS.map((c) => `complete -c vigilsutra -n __fish_use_subcommand -a ${c}`), ...[...VALUE_FLAGS, ...BOOL_FLAGS].map((f) => `complete -c vigilsutra -l ${f}`)].join("\n") + "\n";
  if (shell === "powershell")
    return `Register-ArgumentCompleter -Native -CommandName vigilsutra -ScriptBlock {\n  param($word)\n  '${words}'.Split(' ') | Where-Object { $_ -like "$word*" }\n}\n`;
  return null;
}

function policyOpts(flags: Map<string, string | true>): { policyFile?: string; ignoreProjectPolicy?: boolean } {
  const p = flags.get("policy");
  return { policyFile: typeof p === "string" ? resolve(p) : undefined, ignoreProjectPolicy: flags.has("no-policy") };
}

function auditOpts(root: string, flags: Map<string, string | true>) {
  const since = flags.get("since");
  const advisories = flags.get("advisories");
  const rules = flags.get("rules");
  const vexFile = flags.get("vex");
  const vex = typeof vexFile === "string" ? readVex(resolve(vexFile)) : undefined;
  if (vex?.ignored) process.stderr.write(`Warning: ${vex.ignored} VEX statement(s) were ignored: each needs a reason and a product purl with an exact version.\n`);
  return {
    vex: vex?.statements,
    extraRules: typeof rules === "string" ? loadCustomRules(resolve(rules)).map((c) => c.rule) : undefined,
    root,
    history: !flags.has("no-history"),
    since: typeof since === "string" ? since : undefined,
    staged: flags.has("staged"),
    local: flags.has("local"),
    authors: flags.has("authors"),
    includeSuppressed: flags.has("include-suppressed"),
    advisories: !flags.has("no-advisories"),
    advisoriesFile: typeof advisories === "string" ? resolve(advisories) : undefined,
    noIntel: flags.has("no-intel"),
    installed: flags.has("installed"),
    ...policyOpts(flags)
  };
}

function fail(msg: string, code = 2): never {
  process.stderr.write(`vigilsutra: ${msg}\n`);
  process.exit(code);
}

const EXAMPLES: Record<string, string[]> = {
  audit: ["vigilsutra audit . --fail-on high", "vigilsutra audit . --format sarif --out vigilsutra.sarif --no-report", "vigilsutra audit . --local"],
  report: ["vigilsutra report ."],
  sbom: ["vigilsutra sbom . --out sbom.json"],
  fix: ["vigilsutra fix .", "vigilsutra fix . --apply"],
  baseline: ["vigilsutra baseline . --out .vigilsutra-baseline.json", "vigilsutra baseline . --prune --out .vigilsutra-baseline.json"],
  verify: ["vigilsutra verify . --previous vigilsutra-report/results.json"],
  diff: ["vigilsutra diff base/results.json head/results.json --fail-on high", "vigilsutra diff base.json head.json --format pr-comment --out comment.md"],
  triage: ["vigilsutra triage . --owner ada"],
  stack: ["vigilsutra stack .", "vigilsutra stack . --format cyclonedx --out stack.cdx.json"],
  eol: ["vigilsutra eol . --warn-days 180 --fail-on-eol", "vigilsutra eol . --ics eol.ics"],
  intel: ["vigilsutra intel status", "vigilsutra intel import intel-2026-12-01.tar.gz", "vigilsutra intel sync ./osv-zips --out advisories.json npm maven"],
  exposure: ["vigilsutra exposure VS-SECRET-008", "vigilsutra exposure 3f9a1c2b --disclose"],
  ingest: ["terraform show -json plan.out > plan.json", "vigilsutra ingest plan.json --type tfplan --fail-on high", "vigilsutra ingest scan.sarif --type sarif --with-audit"],
  image: ["docker save -o app.tar app:latest", "vigilsutra image app.tar --sbom app.cdx.json --fail-on high"],
  brief: ["vigilsutra brief . --fail-on high", "vigilsutra brief . --inventory-from deployed.cdx.json --state deployed-brief.json"],
  watch: ["vigilsutra watch .", "vigilsutra watch . --every 15 --max-runs 2"],
  pwned: ["vigilsutra pwned ranges.txt < secret.txt"],
  "watch-org": ["vigilsutra watch-org my-org"],
  vex: ["vigilsutra vex vigilsutra-report/results.json --author ada --out project.openvex.json", "vigilsutra audit . --vex project.openvex.json"],
  import: ["vigilsutra import .gitleaks.toml --policy-out .vigilsutra.yml --rules-out vigilsutra-rules.json", "vigilsutra import .secrets.baseline"],
  ask: ['vigilsutra ask "is axios 1.14.1 safe"', "vigilsutra ask CVE-2021-44228"],
  mcp: ["vigilsutra mcp ."],
  lsp: ["vigilsutra lsp ."],
  evidence: ["vigilsutra evidence . --framework soc2 --sign-key evidence.pem", "vigilsutra evidence verify vigilsutra-evidence/soc2-2026-12-05 --public-key evidence.pub.pem"],
  rules: ["vigilsutra rules list", "vigilsutra rules test rules.json"],
  explain: ["vigilsutra explain VS-SECRET-001"],
  doctor: ["vigilsutra doctor"],
  completion: ["vigilsutra completion bash >> ~/.bashrc"],
  waivers: ["vigilsutra waivers ."],
  "publish-check": ["vigilsutra publish-check", "vigilsutra publish-check . --target docker"],
  advisories: ["vigilsutra advisories status", "vigilsutra advisories verify db.json.gz --sha256 <hex>"],
  "verify-install": ["vigilsutra verify-install vigilsutra-0.20.0.tgz --sums SHA256SUMS"],
  init: ["vigilsutra init . --hook"],
  adapters: ["vigilsutra adapters list"]
};

/** Text taken from scanned files must not drive the terminal. */
const plain = (s: string): string => s.replace(/[\x00-\x1f\x7f-\x9f]/g, "?");

function stackTable(stack: Stack): string {
  const rows = stack.items.map((i) => plain(`${i.kind.padEnd(10)}${i.name} ${i.version}  ${i.file}${i.line ? `:${i.line}` : ""}`));
  const unknown = stack.notIdentified.map((u) => plain(`  ${u.file}:${u.line}  ${u.text} (${u.why})`));
  return [...(rows.length ? rows : ["Nothing identified."]), `${stack.packages.length} package(s) from dependency files; list them with: vigilsutra stack --format json`, ...(unknown.length ? ["Not identified:", ...unknown] : []), ""].join("\n");
}

function eolTable(results: EolResult[], date?: string): string {
  const rank = { eol: 0, ending: 1, supported: 2, unknown: 3 };
  const label = { eol: "END OF LIFE", ending: "ENDING", supported: "supported", unknown: "unknown" };
  const rows = [...results].sort((a, b) => rank[a.state] - rank[b.state]).map((r) => {
    const when = r.eolFrom ? (r.state === "eol" ? ` since ${r.eolFrom}` : ` until ${r.eolFrom} (${r.daysLeft} days)`) : "";
    const more = [r.securityOnly ? "security fixes only" : "", r.latest ? `latest in cycle ${r.latest}` : "", r.why ?? ""].filter(Boolean).join("; ");
    return plain(`${label[r.state].padEnd(12)}${r.item.name} ${r.item.version}${when}${more ? `; ${more}` : ""}  ${r.item.file}`);
  });
  return [...(rows.length ? rows : ["Nothing identified."]), `Lifecycle data: endoflife.date${date ? `, ${date}` : ""}.`, ""].join("\n");
}

/** The part of the help text about one command, with examples. */
function commandHelp(command: string): string {
  const lines = HELP.split("\n");
  const out: string[] = [];
  let inside = false;
  for (const line of lines) {
    if (/^ {2}\S/.test(line)) inside = line.trim().split(" ")[0] === command;
    else if (!/^ {6}/.test(line)) inside = false;
    if (inside) out.push(line);
  }
  // `report` takes the same flags as `audit`.
  return [`vigilsutra ${command}`, "", ...out, "", "Examples:", ...(EXAMPLES[command] ?? []).map((e) => `  ${e}`), ""].join("\n");
}

function checkRoot(p: string): string {
  const abs = resolve(p);
  if (!existsSync(abs) || !statSync(abs).isDirectory()) fail(`not a directory: ${p}`);
  return realpathSync(abs);
}

const REPORT_FILES: [string, Format][] = [["report.md", "markdown"], ["report.html", "html"], ["results.json", "json"], ["results.sarif", "sarif"]];
/** Folders that are commonly deployed or published. */
const PUBLISHED = new Set(["docs", "public", "static", "site", "www", "dist", "build", "out"]);

/** The `files` entries of the project's package.json, without leading `./`. */
function packageFiles(root: string): string[] {
  try {
    const { files } = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { files?: unknown };
    return Array.isArray(files) ? files.filter((x): x is string => typeof x === "string").map((x) => x.replace(/^\.?\//, "")) : [];
  } catch {
    return [];
  }
}

/**
 * Writes report.md, report.html, results.json and results.sarif, readable by the owner only.
 * A folder that holds nothing else also gets a .gitignore so reports are not committed by accident.
 */
function writeReportFolder(dir: string, result: ScanResult, root: string, theme?: Theme): void {
  const check = (target: string): void => {
    for (const base of [root, process.cwd()]) refuseLinks(base, target);
  };
  check(dir);
  for (const name of [".gitignore", ...REPORT_FILES.map(([file]) => file)]) check(join(dir, name));
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const ours = new Set([".gitignore", ...REPORT_FILES.map(([name]) => name)]);
  const shared = readdirSync(dir).some((name) => !ours.has(name));
  for (const [name, format] of REPORT_FILES) writeFileSync(join(dir, name), render(result, format, false, theme), { mode: 0o600 });
  // Never replace or add an ignore-everything file in a folder with other content, such as the project root.
  if (shared) process.stderr.write(`Warning: ${dir} holds other files, so no .gitignore was written. Do not commit or publish the reports.\n`);
  else writeFileSync(join(dir, ".gitignore"), "# Reports contain file paths and redacted excerpts; do not commit them.\n*\n");
  const top = relative(root, realpathSync(dir)).split(/[\\/]/)[0];
  if (top && packageFiles(root).some((entry) => entry === top || entry.startsWith(`${top}/`))) process.stderr.write(`Warning: package.json "files" includes "${top}/", so the reports would be published with the package.\n`);
  if (PUBLISHED.has(top)) process.stderr.write(`Warning: reports are inside "${top}/", which is often published. Choose another --report-dir.\n`);
}

function writeOut(file: string, data: string): void {
  const abs = resolve(file);
  refuseLinks(process.cwd(), abs);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, data);
}

function sev(v: string | true | undefined): Severity | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "string" || !SEVERITY_ORDER.includes(v as Severity)) fail("--fail-on must be one of critical|high|medium|low|info");
  return v as Severity;
}

async function loadExtra(name: string): Promise<{ sync?: (target: string, outFile: string, ecosystems: string[]) => Promise<string>; send?: (url: string, report: ScanResult) => Promise<void>; run?: (org: string) => Promise<string[]> }> {
  return import(pathToFileURL(join(PACKAGE_ROOT, "extras", name)).href);
}

async function runBrief(root: string, flags: Map<string, string | true>): Promise<number> {
  const sbom = flags.get("inventory-from");
  const given = typeof sbom === "string" ? componentsFromSbom(resolve(sbom), basename(sbom)) : undefined;
  const baseline = flags.get("baseline");
  const options = { ...auditOpts(root, flags), baselineFile: typeof baseline === "string" ? resolve(baseline) : undefined };
  const result = audit(given ? { ...options, files: [], components: given.components, evidenceOnly: true, history: false } : options);
  if (given && result.notAssessed.includes("vulnerability advisories")) fail("no advisory data was loaded, so the SBOM was not checked", 3);
  const stateFlag = flags.get("state");
  const file = resolve(typeof stateFlag === "string" ? stateFlag : join(root, ".vigilsutra", given ? "brief-sbom.json" : "brief.json"));
  const base = typeof stateFlag === "string" ? process.cwd() : root;
  refuseLinks(base, file);
  const brief = makeBrief(result, readState(file), result.generatedAt);
  if (gitTracks(file, createGitCache()) === true) brief.notes.push("The history file is tracked by git: whoever can commit can change what counts as new. Keep it outside the repository for a gate.");
  if (given?.skipped) brief.notes.push(`${given.skipped} SBOM component(s) without a usable package URL were not checked.`);
  const bulletinFile = join(root, ".vigilsutra", "bulletins.json");
  if (!given && existsSync(bulletinFile)) {
    try {
      const services = readStack(root).items.flatMap((i) => [i.name, i.product ?? ""]);
      for (const line of bulletinsFor(services, readFileSync(bulletinFile, "utf8"))) brief.notes.push(line);
    } catch {
      brief.notes.push("Bulletins were not applied: the stack or the bulletin file could not be read.");
    }
  }
  const created = !existsSync(dirname(file));
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  if (created && typeof stateFlag !== "string") writeFileSync(join(dirname(file), ".gitignore"), "# Local scan history.\n*\n");
  writeFileSync(file, JSON.stringify(brief.state) + "\n", { mode: 0o600 });
  const notify = flags.get("notify-url");
  if (typeof notify === "string") {
    if (!/^https:\/\//i.test(notify)) fail("--notify-url must be an https URL");
    await (await loadExtra("notify.mjs")).send!(notify, result);
  }
  const { state: _state, ...shown } = brief;
  process.stdout.write(flags.get("format") === "json" ? JSON.stringify({ ...shown, ...(result.intel ? { intel: result.intel } : {}) }, null, 2) + "\n" : briefText(brief, result.intel));
  const failOn = sev(flags.get("fail-on"));
  if (failOn && [...brief.added, ...brief.changed].some((t) => SEVERITY_ORDER.indexOf(t.severity) >= SEVERITY_ORDER.indexOf(failOn))) return 1;
  if (failOn && result.scope.truncated) fail(`scan incomplete (${result.scope.truncatedReason}); --fail-on cannot pass.`, 3);
  return 0;
}

async function main(): Promise<void> {
  let argv = process.argv.slice(2);
  // Bare `vigilsutra` in a terminal scans the current folder. Scripts and pipes still get the help text.
  if (!argv.length && process.stdout.isTTY) argv = ["report"];
  if (argv[0] === "help" && COMMANDS.includes(argv[1] ?? "")) {
    process.stdout.write(commandHelp(argv[1]));
    return;
  }
  if (!argv.length || argv[0] === "--help" || argv[0] === "-h" || argv[0] === "help") {
    process.stdout.write(HELP);
    return;
  }
  if (argv[0] === "--version" || argv[0] === "-v") {
    process.stdout.write(VERSION + "\n");
    return;
  }
  const cmd = argv[0];
  const { pos, flags } = parse(argv.slice(1));
  if (flags.has("help")) {
    process.stdout.write(COMMANDS.includes(cmd) ? commandHelp(cmd) : HELP);
    return;
  }
  const forced = !!process.env.FORCE_COLOR && process.env.FORCE_COLOR !== "0";
  const color = !flags.has("no-color") && !process.env.NO_COLOR && (forced || !!process.stdout.isTTY);

  switch (cmd) {
    case "audit":
    case "report": {
      const root = checkRoot(pos[0] ?? ".");
      const format = (flags.get("format") as string | undefined) ?? "text";
      if (!FORMATS.includes(format as Format)) fail(`unknown format "${format}"`);
      const baselineFile = flags.get("baseline");
      const pol = policyOpts(flags);
      const quiet = flags.has("quiet");
      // Progress goes to a terminal only, so logs and pipes stay clean.
      if (!quiet && process.stderr.isTTY) process.stderr.write("Scanning...\n");
      const started = Date.now();
      const result = audit({
        ...auditOpts(root, flags),
        baselineFile: typeof baselineFile === "string" ? resolve(baselineFile) : undefined
      });
      const took = ((Date.now() - started) / 1000).toFixed(1);
      const maxAge = flags.get("max-intel-age");
      let staleIntel = "";
      if (maxAge !== undefined) {
        let limit = 0;
        try {
          limit = parseAge(String(maxAge));
        } catch (e) {
          fail(`--max-intel-age: ${(e as Error).message}`);
        }
        const age = result.intel ? Date.now() - Date.parse(result.intel.generatedAt) : Infinity;
        if (age > limit) staleIntel = result.intel ? `the advisory data (${result.intel.source}) is dated ${result.intel.generatedAt.slice(0, 10)}, older than ${String(maxAge)}` : "no advisory data was used";
      }
      const projectPolicy = loadPolicy(root, { explicitFile: pol.policyFile, ignoreProjectPolicy: pol.ignoreProjectPolicy });
      const failOn = sev(flags.get("fail-on")) ?? projectPolicy.failOn;
      const theme = (flags.get("theme") as Theme | undefined) ?? projectPolicy.reportTheme;
      if (theme !== undefined && !THEMES.includes(theme)) fail("--theme must be auto, light, dark or mix");
      const url = flags.get("report-url");
      if (url !== undefined && format !== "pr-comment") fail("--report-url works with --format pr-comment");
      const show = (colored: boolean): string =>
        typeof url === "string" ? prComment(result.findings, { reportUrl: reportUrl(url), notes: result.scope.truncated ? ["This scan is incomplete."] : [] }) : render(result, format as Format, colored, theme);
      const out = flags.get("out");
      if (typeof out === "string") {
        writeOut(out, show(false));
        process.stderr.write(`Report written to ${out} (${result.summary.total} findings)\n`);
      } else if (quiet && format === "text") process.stdout.write(`${result.summary.total} finding(s): ${[...SEVERITY_ORDER].reverse().map((s) => `${result.summary.bySeverity[s]} ${s}`).join(", ")}\n`);
      else {
        process.stdout.write(show(color));
        const first = result.findings.find((f) => !f.pathContext) ?? result.findings[0];
        if (format === "text" && first) process.stdout.write(`Next step: ${first.ruleId} at ${first.path}:${first.startLine}. ${first.remediation.split(". ")[0].replace(/\.$/, "")}.\n`);
      }
      if (flags.has("annotate")) process.stdout.write(annotations(result));
      // Readable reports are files, not only a terminal scrollback. Stdout stays the chosen format.
      const dirFlag = flags.get("report-dir");
      if (!flags.has("no-report")) {
        const dir = resolve(typeof dirFlag === "string" ? dirFlag : "vigilsutra-report");
        writeReportFolder(dir, result, root, theme);
        if (!quiet) process.stderr.write(`Reports written to ${dir}\n  report.html  open this in a browser\n  report.md    Markdown version\n  results.json, results.sarif  for tools and CI\n`);
      }
      if (!quiet && (process.stderr.isTTY || flags.has("verbose"))) process.stderr.write(`Scanned ${result.scope.filesScanned} files in ${took} s.\n`);
      if (flags.has("verbose")) for (const note of result.limitations) process.stderr.write(`note: ${note}\n`);
      // Safe to paste into a bug report: counts and versions only.
      if (flags.has("debug")) process.stderr.write(`debug: ${JSON.stringify({ version: VERSION, node: process.version, platform: process.platform, flags: [...flags.keys()].sort(), seconds: Number(took), files: result.scope.filesScanned, bytes: result.scope.bytesScanned, findings: result.summary.total, truncated: result.scope.truncated })}\n`);
      if (failOn && exceeds(result, failOn, flags.has("ignore-dev"), flags.has("stable-only"))) process.exit(1);
      if (staleIntel) fail(`${staleIntel}; --max-intel-age cannot pass.`, 3);
      const minEpssFlag = flags.get("min-epss");
      const minEpss = minEpssFlag === undefined ? undefined : Number(minEpssFlag);
      if (minEpss !== undefined && !(minEpss >= 0 && minEpss <= 1)) fail("--min-epss needs a number from 0 to 1, such as 0.1");
      const gate = threatGate(result, flags.has("fail-on-kev"), minEpss, flags.has("fail-on-overdue-kev") ? stamp().slice(0, 10) : undefined);
      if (gate === "fail") process.exit(1);
      if (gate === "nodata") fail("--fail-on-kev, --fail-on-overdue-kev and --min-epss need known-exploited data (with due dates) or score data: import a current intel bundle (vigilsutra intel import). The gate cannot pass without it.", 3);
      if (flags.has("fail-on-eol") || projectPolicy.eolFail) {
        if (result.findings.some((f) => f.ruleId === "VS-EOL-001")) process.exit(1);
        if (!result.intel?.eol || flags.has("staged") || flags.has("since")) fail("the end-of-life gate needs an intel bundle with eol.json and a worktree scan: import one (vigilsutra intel import). The gate cannot pass without it.", 3);
      }
      // A gate cannot pass on a scan that did not finish.
      if (failOn && result.scope.truncated) fail(`scan incomplete (${result.scope.truncatedReason}); --fail-on cannot pass. Raise timeLimitMs or maxFiles, or narrow the path.`, 3);
      return;
    }
    case "exposure": {
      const [what, project] = pos;
      if (!what) fail("usage: vigilsutra exposure <fingerprint|RULE-ID> [path]");
      const root = checkRoot(project ?? ".");
      let ruleId = what.toUpperCase();
      let location: string | undefined;
      let inHistory = false;
      if (/^[0-9a-f]{8,32}$/i.test(what)) {
        const report = loadReport(resolve((flags.get("previous") as string | undefined) ?? join(root, "vigilsutra-report", "results.json")));
        const matches = report.findings.filter((f) => f.fingerprint.startsWith(what.toLowerCase()));
        if (matches.length !== 1) fail(matches.length ? "several findings start with that; give more characters" : "no finding with that fingerprint in the report");
        ruleId = matches[0].ruleId;
        location = plain(`${matches[0].path}:${matches[0].startLine}`);
        inHistory = matches[0].path.startsWith("git-history/");
      }
      const exposure = exposureFor(ruleId, { location, remote: remoteOf(root), inHistory });
      if (flags.get("format") === "json") process.stdout.write(JSON.stringify(exposure, null, 2) + "\n");
      else process.stdout.write(flags.has("disclose") ? disclosureText(exposure) : exposureText(exposure));
      return;
    }
    case "ingest": {
      const type = flags.get("type");
      if (!pos[0] || typeof type !== "string" || !INGEST_TYPES.includes(type as IngestType)) fail(`usage: vigilsutra ingest <file> --type ${INGEST_TYPES.join("|")}`);
      const format = (flags.get("format") as string | undefined) ?? "text";
      if (!FORMATS.includes(format as Format)) fail(`unknown format "${format}"`);
      let result = ingest(pos[0], type as IngestType);
      if (flags.has("with-audit")) {
        const root = checkRoot(dirname(resolve(pos[0])));
        result = mergeScan(audit({ ...auditOpts(root, flags), history: false, ignoreProjectPolicy: true }), result);
      }
      const out = flags.get("out");
      if (typeof out === "string") {
        writeOut(out, render(result, format as Format, false));
        process.stderr.write(`Report written to ${out} (${result.summary.total} findings)\n`);
      } else process.stdout.write(render(result, format as Format, color));
      const dir = flags.get("report-dir");
      if (typeof dir === "string") writeReportFolder(resolve(dir), result, process.cwd());
      const failOn = sev(flags.get("fail-on"));
      if (failOn && exceeds(result, failOn)) process.exit(1);
      if (failOn && result.scope.truncated) fail(`input not fully read (${result.scope.truncatedReason}); --fail-on cannot pass.`, 3);
      return;
    }
    case "image": {
      if (!pos[0]) fail("usage: vigilsutra image <image.tar> (make it with: docker save -o image.tar <name>)");
      const format = (flags.get("format") as string | undefined) ?? "text";
      if (!FORMATS.includes(format as Format)) fail(`unknown format "${format}"`);
      const advFile = flags.get("advisories");
      const report = scanImage(pos[0], { noIntel: flags.has("no-intel"), advisories: !flags.has("no-advisories"), advisoriesFile: typeof advFile === "string" ? resolve(advFile) : undefined });
      const sbomFile = flags.get("sbom");
      if (typeof sbomFile === "string") {
        writeOut(sbomFile, imageSbom(report, VERSION));
        process.stderr.write(`SBOM written to ${sbomFile}\n`);
      }
      const out = flags.get("out");
      if (typeof out === "string") {
        writeOut(out, render(report.result, format as Format, false));
        process.stderr.write(`Report written to ${out} (${report.result.summary.total} findings)\n`);
      } else {
        process.stdout.write(render(report.result, format as Format, color));
        if (format === "text") process.stdout.write(`${plain(report.result.limitations[0])}\n`);
      }
      const dir = flags.get("report-dir");
      if (typeof dir === "string") writeReportFolder(resolve(dir), report.result, process.cwd());
      const failOn = sev(flags.get("fail-on"));
      if (failOn && exceeds(report.result, failOn)) process.exit(1);
      if (failOn && report.result.scope.truncated) fail(`image not fully read (${report.result.scope.truncatedReason}); --fail-on cannot pass.`, 3);
      return;
    }
    case "brief": {
      if (flags.has("since") || flags.has("staged")) fail("brief compares whole scans; --since and --staged would report everything else as gone");
      const code = await runBrief(checkRoot(pos[0] ?? "."), flags);
      if (code) process.exit(code);
      return;
    }
    case "watch": {
      const everyRaw = flags.get("every");
      const maxRaw = flags.get("max-runs");
      let runs = 1;
      if (everyRaw !== undefined) {
        if (typeof everyRaw !== "string" || !/^\d+$/.test(everyRaw) || Number(everyRaw) < 1 || Number(everyRaw) > 1440) fail("--every must be a whole number of minutes from 1 to 1440");
        if (maxRaw === undefined) process.stderr.write("watch: one run. A sleeping process is a poor scheduler. Use --max-runs, or the CronJob and systemd timer in docs/response.md.\n");
      }
      if (maxRaw !== undefined) {
        if (typeof maxRaw !== "string" || !/^\d+$/.test(maxRaw) || Number(maxRaw) < 1 || Number(maxRaw) > 100) fail("--max-runs must be a whole number from 1 to 100");
        runs = Number(maxRaw);
      }
      const root = checkRoot(pos[0] ?? ".");
      for (let i = 0; i < runs; i++) {
        if (i > 0 && typeof everyRaw === "string") await new Promise((r) => setTimeout(r, Number(everyRaw) * 60 * 1000));
        const code = await runBrief(root, flags);
        if (code) process.exit(code);
      }
      return;
    }
    case "pwned": {
      if (!pos[0]) fail("usage: vigilsutra pwned <range-file>  (the value is read from stdin and never printed)");
      const range = readRegular(resolve(pos[0]), 64 * 1024 * 1024);
      if (!range) fail("the range file could not be read, or is over 64 MB");
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const value = Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
      if (!value || value.length > 4096) fail(value ? "the value is longer than 4096 characters" : "no value on stdin");
      process.stdout.write(pwned(value, range.toString("utf8")) + "\n");
      return;
    }
    case "watch-org": {
      if (!pos[0]) fail("usage: vigilsutra watch-org <org>");
      try {
        const names = await (await loadExtra("watch-org.mjs")).run!(pos[0]);
        process.stdout.write(names.length ? names.join("\n") + "\n" : "No public repository was returned.\n");
      } catch (e) {
        fail((e as Error).message);
      }
      return;
    }
    case "vex": {
      if (!pos[0]) fail("usage: vigilsutra vex <results.json> [--author <name>] [--out <file>]");
      const text = vexSkeleton(loadReport(resolve(pos[0])), stamp(), (flags.get("author") as string | undefined) ?? "unnamed");
      const out = flags.get("out");
      if (typeof out === "string") {
        writeOut(out, text);
        process.stderr.write(`VEX written to ${out}. Edit each statement: only "not_affected" with a justification changes an audit.\n`);
      } else process.stdout.write(text);
      return;
    }
    case "import": {
      if (!pos[0]) fail("usage: vigilsutra import <file> [--type gitleaks|detect-secrets|trufflehog] [--policy-out <file>] [--rules-out <file>]");
      const raw = readRegular(resolve(pos[0]), 5 * 1024 * 1024);
      if (!raw) fail(`cannot read ${plain(pos[0])} (missing, not a regular file, or over 5 MB)`);
      const text = raw!.toString("utf8");
      const given = flags.get("type");
      const type = typeof given === "string" ? given : guessType(pos[0], text);
      if (!type || !IMPORT_TYPES.includes(type as ImportType)) fail(`say which tool wrote it: --type ${IMPORT_TYPES.join("|")}`);
      let result;
      try {
        result = importConfig(type as ImportType, text);
      } catch (e) {
        return fail(`${plain(pos[0])}: ${plain((e as Error).message)}`);
      }
      for (const [flag, data] of [["policy-out", result.ignore.length ? policyText(result, plain(basename(pos[0]))) : ""], ["rules-out", result.rules.length ? JSON.stringify({ rules: result.rules }, null, 2) + "\n" : ""]] as const) {
        const target = flags.get(flag);
        if (typeof target !== "string") continue;
        if (!data) process.stderr.write(`Nothing to write for --${flag}.\n`);
        else if (existsSync(resolve(target))) fail(`${plain(target)} already exists; imports never overwrite. Name a new file.`);
        else {
          writeOut(target, data);
          process.stderr.write(`Wrote ${plain(target)}\n`);
        }
      }
      process.stdout.write(importReport(result));
      return;
    }
    case "ask": {
      if (!pos.length) fail('usage: vigilsutra ask "is axios 1.14.1 safe"');
      process.stdout.write(answer(loadKnowledge(flags.has("no-intel")), pos.join(" "), (flags.get("ecosystem") as string | undefined) ?? "npm") + "\n");
      return;
    }
    case "mcp": {
      serve(checkRoot(pos[0] ?? "."));
      return;
    }
    case "evidence": {
      if (pos[0] === "verify") {
        if (!pos[1]) fail("usage: vigilsutra evidence verify <dir> [--public-key <file>]");
        const publicKey = flags.get("public-key");
        const checked = verifyBundle(resolve(pos[1]), typeof publicKey === "string" ? resolve(publicKey) : undefined);
        if (!checked.ok) {
          process.stderr.write(checked.problems.map((p) => `problem: ${p}\n`).join(""));
          process.exit(1);
        }
        process.stdout.write(checked.signed ? "The files match their checksums and the signature matches this key.\n" : "The files match their checksums. No public key was given, so who made the bundle was not checked.\n");
        return;
      }
      const framework = flags.get("framework");
      if (typeof framework !== "string") fail(`evidence needs --framework ${Object.keys(frameworks()).join("|")}`);
      const root = checkRoot(pos[0] ?? ".");
      const pol = policyOpts(flags);
      const policy = loadPolicy(root, { explicitFile: pol.policyFile, ignoreProjectPolicy: pol.ignoreProjectPolicy });
      const result = audit(auditOpts(root, flags));
      const stateFlag = flags.get("state");
      const history = readState(resolve(typeof stateFlag === "string" ? stateFlag : join(root, ".vigilsutra", "brief.json")));
      if (typeof stateFlag === "string" && !history) fail(`no history at ${stateFlag}; run vigilsutra brief with --state first`);
      const evidence = buildEvidence(result, framework, { sla: policy.sla, history, waivers: policy.waivers });
      const out = flags.get("out");
      const dir = resolve(typeof out === "string" ? out : join("vigilsutra-evidence", `${framework}-${result.generatedAt.slice(0, 10)}`));
      refuseLinks(process.cwd(), dir);
      const signKey = flags.get("sign-key");
      const written = writeBundle(dir, evidence, result, typeof signKey === "string" ? resolve(signKey) : undefined);
      process.stdout.write(`Evidence bundle in ${dir}: ${written.join(", ")}\n${evidence.disclaimer}\n`);
      if (flags.has("fail-on-overdue")) {
        if (!policy.sla || !history || result.scope.truncated) fail("--fail-on-overdue needs sla.<severity> in the policy, a brief history and a complete scan", 3);
        if (evidence.remediation.overdue?.length) {
          process.stderr.write(`${evidence.remediation.overdue.length} finding(s) are past their time limit.\n`);
          process.exit(1);
        }
      }
      return;
    }
    case "lsp": {
      serveLsp(checkRoot(pos[0] ?? "."));
      return;
    }
    case "baseline": {
      const root = checkRoot(pos[0] ?? ".");
      const out = flags.get("out");
      if (typeof out !== "string") fail("baseline needs --out <file>");
      let result = audit(auditOpts(root, flags));
      if (flags.has("prune")) {
        // Keep only what the existing file already accepts; new findings are not added.
        const remaining = new Set(audit({ ...auditOpts(root, flags), baselineFile: resolve(out) }).findings.map((f) => f.fingerprint));
        result = { ...result, findings: result.findings.filter((f) => !remaining.has(f.fingerprint)) };
      }
      writeOut(out, JSON.stringify({ tool: "vigilsutra", version: VERSION, createdAt: result.generatedAt, fingerprints: result.findings.map((f) => f.fingerprint).sort(), entries: result.findings.filter((f) => f.path !== "." && !f.path.startsWith("git-history/")).map((f) => ({ path: f.path, key: contentKey(f) })) }, null, 2) + "\n");
      process.stdout.write(`Baseline of ${result.findings.length} finding(s) written to ${out}\n`);
      return;
    }
    case "verify": {
      const root = checkRoot(pos[0] ?? ".");
      const prevFile = flags.get("previous");
      if (typeof prevFile !== "string") fail("verify needs --previous <results.json>");
      let prev: ScanResult;
      try {
        prev = JSON.parse(readFileSync(resolve(prevFile), "utf8")) as ScanResult;
      } catch (e) {
        fail(`cannot read previous results: ${(e as Error).message}`);
      }
      if (!Array.isArray(prev?.findings) || prev.findings.some((f) => typeof f?.fingerprint !== "string")) fail("previous file is not a VigilSutra JSON result");
      const now = audit(auditOpts(root, flags));
      const before = new Map(prev.findings.map((f) => [f.fingerprint, f]));
      const after = new Map(now.findings.map((f) => [f.fingerprint, f]));
      const resolved = [...before.values()].filter((f) => !after.has(f.fingerprint));
      const added = [...after.values()].filter((f) => !before.has(f.fingerprint));
      const persisting = [...after.values()].filter((f) => before.has(f.fingerprint));
      process.stdout.write(`Verify: ${resolved.length} no longer detected, ${persisting.length} persisting, ${added.length} new.\n`);
      for (const f of resolved) process.stdout.write(`  gone      ${f.ruleId} ${f.path}:${f.startLine}\n`);
      for (const f of added) process.stdout.write(`  NEW       ${f.ruleId} ${f.path}:${f.startLine} [${f.severity}]\n`);
      for (const f of persisting) process.stdout.write(`  remaining ${f.ruleId} ${f.path}:${f.startLine} [${f.severity}]\n`);
      process.stdout.write("'No longer detected' means the rule no longer matches; it is not proof the weakness is fixed. Review the change and re-test.\n");
      if (added.length) process.exit(1);
      return;
    }
    case "diff": {
      if (pos.length !== 2) fail("usage: vigilsutra diff <base.json> <head.json>");
      const format = (flags.get("format") as string | undefined) ?? "text";
      if (!["text", "json", "pr-comment"].includes(format)) fail("diff --format must be text, json or pr-comment");
      const url = flags.get("report-url");
      if (url !== undefined && format !== "pr-comment") fail("--report-url works with --format pr-comment");
      const read = (file: string): ScanResult => {
        try {
          return loadReport(resolve(file));
        } catch (e) {
          fail((e as Error).message);
        }
      };
      const [base, head] = [read(pos[0]), read(pos[1])];
      const delta = diffReports(base, head);
      const text =
        format === "json"
          ? `${JSON.stringify(delta, null, 2)}\n`
          : format === "pr-comment"
            ? prComment(delta.added, { fixed: delta.fixed.length, notes: delta.notes, reportUrl: typeof url === "string" ? reportUrl(url) : undefined })
            : deltaText(delta);
      const out = flags.get("out");
      if (typeof out === "string") writeOut(out, text);
      else process.stdout.write(text);
      const failOn = sev(flags.get("fail-on"));
      if (failOn && exceeds({ ...head, findings: delta.added }, failOn, flags.has("ignore-dev"), flags.has("stable-only"))) process.exitCode = 1;
      else if (failOn && head.scope.truncated) fail("the new report is incomplete; --fail-on cannot pass", 3);
      return;
    }
    case "triage": {
      const root = checkRoot(pos[0] ?? ".");
      const owner = flags.get("owner");
      if (typeof owner !== "string") fail("triage needs --owner <your name>; it is written into each waiver");
      if (flags.has("no-policy")) fail("triage writes waivers to the policy file, so it cannot run with --no-policy");
      const days = flags.has("days") ? Number(flags.get("days")) : 90;
      if (!Number.isInteger(days) || days < 1 || days > 365) fail("--days must be a whole number from 1 to 365");
      const named = flags.get("baseline");
      const baselineFile = typeof named === "string" ? resolve(named) : join(root, ".vigilsutra-baseline.json");
      const policyFile = policyOpts(flags).policyFile ?? join(root, ".vigilsutra.yml");
      // What the baseline already accepts is not asked again.
      const result = audit({ ...auditOpts(root, flags), baselineFile: existsSync(baselineFile) ? baselineFile : undefined });
      void triage(result, { root, owner, baselineFile, policyFile, days, input: process.stdin, output: (t) => process.stdout.write(t) })
        .then(({ written, decisions }) => {
          if (!written.length && (decisions.accepted.length || decisions.waivers.length)) {
            process.stderr.write("Input ended before the review was finished, so nothing was written.\n");
            process.exitCode = 2;
          }
          process.stdin.destroy();
        })
        .catch((e: Error) => {
          process.stderr.write(`vigilsutra: ${e.message}\n`);
          process.exitCode = 2;
          process.stdin.destroy();
        });
      return;
    }
    case "sbom": {
      const root = checkRoot(pos[0] ?? ".");
      const text = cycloneDx(readComponents(root), VERSION, projectIdentity(root));
      const out = flags.get("out");
      if (typeof out === "string") {
        writeOut(out, text);
        process.stderr.write(`SBOM written to ${out}\n`);
      } else process.stdout.write(text);
      return;
    }
    case "stack": {
      const root = checkRoot(pos[0] ?? ".");
      const format = String(flags.get("format") ?? "table");
      if (!["table", "json", "cyclonedx"].includes(format)) fail("stack --format takes table, json or cyclonedx");
      const stack = readStack(root);
      const text = format === "cyclonedx" ? cycloneDx(stackComponents(stack), VERSION, projectIdentity(root)) : format === "json" ? JSON.stringify(stack, null, 2) + "\n" : stackTable(stack);
      const out = flags.get("out");
      if (typeof out === "string") {
        writeOut(out, text);
        process.stderr.write(`Inventory written to ${out}\n`);
      } else process.stdout.write(text);
      return;
    }
    case "eol": {
      const root = checkRoot(pos[0] ?? ".");
      const format = String(flags.get("format") ?? "table");
      if (format !== "table" && format !== "json") fail("eol --format takes table or json");
      const eolPolicy = loadPolicy(root, policyOpts(flags));
      const days = String(flags.get("warn-days") ?? eolPolicy.eolWarnDays ?? 90);
      if (!/^\d{1,4}$/.test(days)) fail("--warn-days takes a whole number of days");
      const installed = flags.has("no-intel") ? null : loadInstalled(trustedKeys());
      if (installed && !installed.bundle) process.stderr.write(`vigilsutra: ${installed.problem}\n`);
      const data = installed?.bundle ? eolOf(installed.bundle) : undefined;
      if (!data) fail("no end-of-life data: import an intel bundle that has eol.json (vigilsutra intel import). Nothing was judged.", 3);
      const results = assess(readStack(root).items, data, stamp(), Number(days));
      process.stdout.write(format === "json" ? JSON.stringify({ dataDate: data.date, warnDays: Number(days), results }, null, 2) + "\n" : eolTable(results, data.date));
      const ics = flags.get("ics");
      if (typeof ics === "string") {
        writeOut(ics, eolCalendar(results, stamp()));
        process.stderr.write(`Calendar written to ${ics}\n`);
      }
      if ((flags.has("fail-on-eol") || eolPolicy.eolFail) && results.some((r) => r.state === "eol")) process.exitCode = 1;
      return;
    }
    case "fix": {
      const root = checkRoot(pos[0] ?? ".");
      const result = audit({ ...auditOpts(root, flags), history: false });
      const edits = planFixes(result.findings, root);
      if (!edits.length) {
        process.stdout.write("No safe edits. Secrets, users, and commit SHAs are never invented.\n");
        return;
      }
      for (const e of edits) process.stdout.write(`${e.path}:${e.line} ${e.ruleId}\n- ${e.before}\n+ ${e.after}\n`);
      if (flags.has("apply")) {
        const n = applyFixes(edits, root);
        process.stdout.write(`Applied ${n} edit(s).\n`);
      } else process.stdout.write("Dry run. Pass --apply to write these edits.\n");
      return;
    }
    case "rules": {
      if (pos[0] === "test" && pos[1]) {
        const custom = loadCustomRules(resolve(pos[1]));
        const failures = testCustomRules(custom);
        for (const f of failures) process.stdout.write(`FAIL ${f}\n`);
        const examples = custom.reduce((n, c) => n + c.match.length + c.noMatch.length, 0);
        process.stdout.write(`${custom.length} rule(s), ${examples} example(s), ${failures.length} failure(s)\n`);
        if (failures.length) process.exit(1);
        return;
      }
      if (pos[0] !== "list") fail("usage: vigilsutra rules list [--maturity stable|beta] | rules test <file>");
      const wanted = flags.get("maturity") as string | undefined;
      if (wanted !== undefined && wanted !== "stable" && wanted !== "beta") fail("--maturity must be stable or beta");
      const listed = ALL_RULES.filter((r) => !wanted || maturityOf(r) === wanted);
      process.stdout.write(`Rules version ${RULES_VERSION}: ${listed.length} rules\n`);
      for (const r of listed) process.stdout.write(`${r.id.padEnd(15)} ${r.severity.padEnd(8)} ${r.status.padEnd(13)} ${maturityOf(r).padEnd(6)} ${r.agent.padEnd(13)} ${r.title}\n`);
      return;
    }
    case "explain": {
      // A fingerprint, or its start, explains one finding of an earlier report.
      let found: Finding | undefined;
      if (pos[0] && /^[0-9a-f]{8,32}$/i.test(pos[0])) {
        const file = resolve((flags.get("previous") as string | undefined) ?? join("vigilsutra-report", "results.json"));
        if (!existsSync(file)) fail(`no report at ${file}; run an audit first, or name one with --previous`);
        const report = (JSON.parse(readFileSync(file, "utf8")) ?? {}) as { findings?: Finding[] };
        const matches = (Array.isArray(report.findings) ? report.findings : []).filter((f) => f?.fingerprint?.startsWith(pos[0].toLowerCase()));
        if (matches.length !== 1) fail(matches.length ? "several findings start with that; give more characters" : `no finding with that fingerprint in ${file}`);
        found = matches[0];
      }
      const r = pos[0] ? findRule(found?.ruleId ?? pos[0]) : undefined;
      if (!r) fail(`unknown rule "${found?.ruleId ?? pos[0] ?? ""}". Try: vigilsutra rules list`);
      // Report text comes from the scanned project: keep terminal control characters out.
      const safe = (t: string): string => t.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "?");
      process.stdout.write(
        [
          ...(found ? [`Finding ${safe(found.fingerprint)} at ${safe(found.path)}:${Number(found.startLine)}`, `Evidence: ${safe(String(found.excerpt))}`, found.note ? `Note: ${safe(String(found.note))}` : "", ""] : []),
          `${r.id} v${r.version}: ${r.title}`,
          `Severity ${r.severity} | confidence ${r.confidence} | status ${r.status} | specialist ${r.agent} | category ${r.category}`,
          r.cwe?.length ? `CWE (orientation only): ${r.cwe.join(", ")}` : "",
          "",
          `Why: ${r.description}`,
          `Fix: ${r.remediation}`,
          `Verify: ${r.verification}`,
          `Possible false positives: ${r.falsePositives}`,
          `Maturity: ${maturityOf(r)}`,
          ...referencesOf(r).map((u) => `Reference: ${u}`),
          `To accept one finding: vigilsutra baseline --out .vigilsutra-baseline.json, or a waiver "${r.id}|path|owner|YYYY-MM-DD|reason" in .vigilsutra.yml.`,
          ""
        ]
          .filter((l, i, a) => l !== "" || a[i - 1] !== "")
          .join("\n") + "\n"
      );
      return;
    }
    case "intel": {
      const [sub, arg] = pos;
      const need = (what: string): string => {
        if (!arg) fail(`usage: vigilsutra intel ${sub} <${what}>`);
        return arg;
      };
      const show = (i: ReturnType<typeof describe>): string => `dated ${i.generatedAt.slice(0, 10)} (${i.ageDays} day(s) old), key ${i.keyId}, ${i.files} files, ${(i.bytes / 1048576).toFixed(1)} MB\n  sources: ${i.sources.map((s) => `${s.name}${s.version ? ` ${s.version}` : ""} (${s.license})`).join("; ") || "none listed"}\n`;
      try {
        if (sub === "status") {
          const installed = loadInstalled(trustedKeys());
          if (!installed) process.stdout.write(`No intel bundle installed in ${intelDir()}. Audits use the snapshot shipped with the package.\n`);
          else if (!installed.bundle) fail(installed.problem, 1);
          else process.stdout.write(`Installed intel bundle ${show(describe(installed.bundle))}`);
        } else if (sub === "campaigns") {
          const installed = loadInstalled(trustedKeys());
          if (!installed?.bundle) fail(installed?.problem ?? "no intel bundle is installed; import one first", 3);
          const list = campaignsOf(installed.bundle);
          process.stdout.write(list.length ? list.map((c) => plain(`${c.id}  ${c.date ?? ""}  ${c.name}  ${c.packages.length} package(s)  ${c.reference ?? ""}`) + "\n").join("") : "The installed bundle lists no campaign. Malicious-package reports from OSV are still matched by audit.\n");
        } else if (sub === "verify") {
          const raw = readRegular(resolve(need("bundle")), 512 * 1024 * 1024);
          if (!raw) fail("the bundle could not be read, or is over 512 MB");
          process.stdout.write(`Valid bundle ${show(describe(readBundle(raw, trustedKeys())))}`);
        } else if (sub === "import") {
          const done = importBundle(need("bundle"), trustedKeys(), flags.has("allow-older"));
          process.stdout.write(`Installed intel bundle ${show(done.info)}${done.replaced ? `Replaced the bundle dated ${done.replaced.slice(0, 10)}.\n` : ""}`);
        } else if (sub === "export") {
          const info = exportBundle(need("file"), trustedKeys());
          process.stdout.write(`Copied intel bundle ${show(info)}`);
        } else if (sub === "trust") {
          process.stdout.write(`Trusted key ${trustKey(need("key.pem"))}. Only trust a key you got from the maintainer or your own team.\n`);
        } else if (sub === "sync") {
          const out = flags.get("out");
          if (typeof out !== "string") fail("usage: vigilsutra intel sync <directory-or-https-url> --out <file> [ecosystem...]");
          const dest = resolve(out);
          refuseLinks(process.cwd(), dest);
          const info = await (await loadExtra("intel-sync.mjs")).sync!(need("directory or https URL"), dest, pos.slice(2));
          process.stdout.write(`Wrote ${dest} (${info}). Use it with: vigilsutra audit --advisories "${dest}"\n`);
        } else fail("usage: vigilsutra intel status | campaigns | import <bundle> | verify <bundle> | export <file> | trust <key.pem> | sync <directory> --out <file>");
      } catch (e) {
        fail((e as Error).message);
      }
      return;
    }
    case "advisories": {
      const file = pos[1] ? resolve(pos[1]) : undefined;
      if (pos[0] === "verify" && file) {
        const value = (name: string): string | undefined => flags.get(name) as string | undefined;
        const passed = verifyFile(file, { sha256: value("sha256"), signature: value("signature"), publicKey: value("public-key") });
        // Reading it proves it is a usable snapshot, not only the expected bytes.
        const { generated, packages, ecosystems } = snapshotInfo(loadAdvisoryDb(file));
        if (!packages) fail("the file verifies but holds no advisories");
        process.stdout.write(`Verified ${passed.join(" and ")}. Snapshot ${generated ?? "undated"}, ${packages} packages (${ecosystems.join(", ")}).\nUse it with: vigilsutra audit --advisories "${pos[1]}"\n`);
        return;
      }
      if (pos[0] !== "status") fail("usage: vigilsutra advisories status [file] | advisories verify <file> --sha256 <hex>");
      const { generated, ageDays, packages, ecosystems } = snapshotInfo(loadAdvisoryDb(file ?? defaultAdvisoryPath()));
      process.stdout.write(`Snapshot dated ${generated ?? "unknown"}${ageDays === undefined ? "" : ` (${ageDays} day(s) old)`}\nPackages: ${packages}\nEcosystems: ${ecosystems.join(", ")}\n`);
      return;
    }
    case "verify-install": {
      if (!pos[0]) fail("usage: vigilsutra verify-install <file> [--sums <SHA256SUMS>]");
      const target = resolve(pos[0]);
      const sumsPath = typeof flags.get("sums") === "string" ? resolve(flags.get("sums") as string) : join(dirname(target), "SHA256SUMS");
      if (!existsSync(target)) fail(`no such file: ${pos[0]}`);
      if (!existsSync(sumsPath)) fail(`no SHA256SUMS file at ${sumsPath}; download it from the same release`);
      const wanted = new Map<string, string>();
      for (const line of readFileSync(sumsPath, "utf8").split("\n")) {
        const m = /^([0-9a-f]{64})\s+\*?(.+)$/i.exec(line.trim());
        if (m) wanted.set(basename(m[2]), m[1].toLowerCase());
      }
      const expected = wanted.get(basename(target));
      if (!expected) fail(`${basename(target)} is not listed in ${sumsPath}`, 1);
      const actual = createHash("sha256").update(readFileSync(target)).digest("hex");
      if (actual !== expected) fail(`checksum mismatch for ${basename(target)}: expected ${expected}, got ${actual}. Do not install it.`, 1);
      process.stdout.write(`${basename(target)}: SHA-256 matches ${basename(sumsPath)}.\nThis proves the file is the one the sums list, not who built it. To check the build attestation too, run:\n  gh attestation verify "${pos[0]}" --repo shahvatsalofficial/vigilsutra\n`);
      return;
    }
    case "waivers": {
      const root = checkRoot(pos[0] ?? ".");
      const { waivers } = loadPolicy(root, policyOpts(flags));
      if (!waivers.length) {
        process.stdout.write("No waivers in the policy.\n");
        return;
      }
      for (const w of waivers) {
        const days = Math.ceil((Date.parse(`${w.until}T23:59:59Z`) - Date.now()) / 86400000);
        const state = days <= 0 ? "expired" : days <= 14 ? `expires in ${days} day(s)` : `until ${w.until}`;
        process.stdout.write(`${w.ruleId.padEnd(15)} ${w.path}${w.line ? `:${w.line}` : ""}  ${w.owner}  ${state}  ${w.reason ?? "(no reason)"}\n`);
      }
      return;
    }
    case "completion": {
      const script = completion(pos[0] ?? "");
      if (!script) fail("usage: vigilsutra completion <bash|zsh|fish|powershell>");
      process.stdout.write(script);
      return;
    }
    case "doctor": {
      if (flags.has("prove-offline")) {
        const root = checkRoot(pos[0] ?? ".");
        type Prove = (work: () => void) => Promise<{ call: string; from: string }[]>;
        void (import(pathToFileURL(join(PACKAGE_ROOT, "offline", "prove.mjs")).href) as Promise<{ prove: Prove }>)
          .then(async ({ prove }) => {
            let files = 0;
            const attempts = await prove(() => {
              const result = audit(auditOpts(root, flags));
              files = result.scope.filesScanned;
              for (const format of FORMATS) render(result, format);
            });
            for (const a of attempts) process.stdout.write(`BLOCKED ${a.call}\n  from ${a.from}\n`);
            process.stdout.write(`Audited ${files} files and built every report format: ${attempts.length} network or process call(s) attempted.\n`);
            if (attempts.length) process.exitCode = 1;
          })
          .catch((e: Error) => {
            process.stderr.write(`offline proof failed: ${e.message}\n`);
            process.exitCode = 4;
          });
        return;
      }
      const snapshot = snapshotInfo(loadAdvisoryDb(defaultAdvisoryPath()));
      const lines = [
        `VigilSutra AI ${VERSION}`,
        `Node: ${process.version} ${/^v(2\d|[3-9]\d)\./.test(process.version) ? "(ok)" : "(needs >=20)"}`,
        `OS: ${process.platform} ${process.arch}`,
        `Installed at: ${PACKAGE_ROOT}`,
        `Advisory snapshot: ${snapshot.generated ?? "undated"}${snapshot.ageDays === undefined ? "" : ` (${snapshot.ageDays} day(s) old)`}, ${snapshot.packages} packages. It is not signed.`,
        `Intel bundle: ${(() => {
          const i = loadInstalled(trustedKeys());
          return !i ? "none installed (the shipped snapshot is used)" : i.bundle ? `dated ${describe(i.bundle).generatedAt.slice(0, 10)}, ${describe(i.bundle).ageDays} day(s) old` : i.problem;
        })()}`,
        "Networked commands: none.",
        `Working dir: ${process.cwd()}`,
        `Policy file (.vigilsutra.yml): ${existsSync(join(process.cwd(), ".vigilsutra.yml")) ? "present" : "absent (defaults used)"}`,
        `Rules: ${ALL_RULES.length} (version ${RULES_VERSION})`,
        "Offline readiness: ready. The audit path makes no network requests, needs no API key or model, and executes no scanned code. Check it: doctor --prove-offline.",
        "Telemetry: none.",
        "Adapters:",
        ...ADAPTERS.map((a) => `  ${a.name.padEnd(12)} ${a.status.padEnd(10)} ${a.detail}`),
        `Claude project skills: ${existsSync(join(process.cwd(), ".claude", "skills", ".vigilsutra-managed.json")) ? "installed" : "not-installed"}`
      ];
      process.stdout.write(lines.join("\n") + "\n");
      return;
    }
    case "publish-check": {
      const archive = flags.get("archive") as string | undefined;
      const target = (flags.get("target") as string | undefined) ?? "npm";
      if (target !== "npm" && target !== "docker") fail("--target must be npm or docker");
      if (archive !== undefined && (pos[0] !== undefined || flags.has("target"))) fail("--archive checks one built package; do not combine it with a path or --target");
      if (archive !== undefined && !existsSync(archive)) fail(`no archive at ${archive}`);
      const result = archive === undefined ? publishCheck(checkRoot(pos[0] ?? "."), target) : archiveCheck(resolve(archive));
      process.stdout.write(flags.get("format") === "json" ? `${JSON.stringify(result, null, 2)}\n` : publishText(result));
      if (publishFails(result)) process.exitCode = 1;
      return;
    }
    case "init": {
      const root = checkRoot(pos[0] ?? ".");
      const file = join(root, ".vigilsutra.yml");
      const tpl = readFileSync(join(PACKAGE_ROOT, "policies", "safe-default.yaml"), "utf8");
      try {
        // "wx" creates the file only if it does not exist, atomically (no check-then-write race).
        writeFileSync(file, tpl, { flag: "wx" });
        process.stdout.write(`Created ${file}\n`);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "EEXIST") process.stdout.write(".vigilsutra.yml already exists; not modified.\n");
        else throw e;
      }
      if (flags.has("hook")) {
        const located = locateGit(root);
        if (!located) fail("--hook needs a git directory for this project");
        const dest = join(located.gitDir, "hooks", "pre-commit");
        const hook = readFileSync(join(PACKAGE_ROOT, "templates", "pre-commit"), "utf8");
        try {
          mkdirSync(join(located.gitDir, "hooks"), { recursive: true });
          writeFileSync(dest, hook, { flag: "wx", mode: 0o755 });
          process.stdout.write(`Created ${dest}\n`);
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code === "EEXIST") process.stdout.write("pre-commit hook already exists; not modified.\n");
          else throw e;
        }
      }
      return;
    }
    case "adapters": {
      const sub = pos[0];
      if (sub === "list") {
        for (const a of ADAPTERS) process.stdout.write(`${a.name.padEnd(12)} ${a.status.padEnd(10)} ${a.detail}\n`);
        return;
      }
      const names = new Set(["claude", "cursor", "codex", "gemini", "copilot"]);
      if ((sub === "install" || sub === "uninstall") && names.has(pos[1] ?? "")) {
        const adapter = pos[1] as AdapterName;
        const proj = checkRoot(typeof flags.get("project") === "string" ? (flags.get("project") as string) : ".");
        if (sub === "uninstall") {
          const removed = uninstallAdapter(proj, adapter);
          process.stdout.write(removed.length ? `Removed:\n${removed.map((r) => "  " + r).join("\n")}\n` : "Nothing installed by VigilSutra found.\n");
          return;
        }
        const force = flags.has("force");
        if (flags.has("dry-run")) {
          for (const p of planAdapter(proj, adapter, force)) process.stdout.write(`${p.action.padEnd(12)} ${p.to}\n`);
          process.stdout.write("Dry run: no files written.\n");
          return;
        }
        for (const p of installAdapter(proj, adapter, force)) process.stdout.write(`${p.action.padEnd(12)} ${p.to}\n`);
        process.stdout.write("Existing files are never overwritten without --force. In-IDE behaviour is not automated-tested.\n");
        return;
      }
      fail("usage: vigilsutra adapters list | install <claude|cursor|codex|gemini|copilot> | uninstall <claude|cursor|codex|gemini|copilot>");
    }
    default:
{
      const near = closest(cmd, COMMANDS);
      fail(`unknown command "${cmd}".${near ? ` Did you mean "${near}"?` : ""} Run: vigilsutra --help`);
    }
  }
}

// `vigilsutra rules list | head -1` closes the pipe early. Keep the exit code that was already decided.
process.stdout.on("error", (e: NodeJS.ErrnoException) => {
  if (e.code !== "EPIPE" && e.code !== "EOF") throw e;
  process.exit(process.exitCode ?? 0);
});

main().catch((e) => {
  const error = e as Error;
  if (process.argv.includes("--debug")) process.stderr.write(`${error.stack}\n`);
  const defect = error instanceof TypeError || error instanceof RangeError || error instanceof ReferenceError;
  fail(defect ? `internal error: ${error.message}. Run again with --debug and report it.` : error.message, defect ? 4 : 2);
});
