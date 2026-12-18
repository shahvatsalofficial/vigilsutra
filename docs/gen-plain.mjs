#!/usr/bin/env node

/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
// One source for the short FAQ, glossary, role notes, first-15-minute page, and troubleshooting.
// Writes the README section, the docs site pages, and docs/plain-language.md.
// shahvatsal.com is a different site. This file does not publish there.
//
//   node docs/gen-plain.mjs          write the files
//   node docs/gen-plain.mjs --check  fail if a file differs or an answer is too hard
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MAX_WORDS = 80;
const MAX_GRADE = 8;
const BANNED = ["SAST", "CVE", "EPSS", "KEV", "NIST", "OWASP", "SOC", "GDPR", "PCI", "ISO", "SBOM", "taint", "provenance", "attestation"];

export const FAQ = [
  ["What is VigilSutra?", "VigilSutra is a command you run on a folder of code. It reads the files on your computer. It lists secrets and risky settings it knows how to spot. It also says how to check the fix. It does not send the files anywhere."],
  ["Does it send my code anywhere?", "No. The scan makes no network request. It does not phone home, and it does not count how you use it. A test checks this. If you paste a report into an AI chat, that chat's own rules apply. Share the redacted results file, not the source."],
  ["What will it not find?", "It will not find every bug. It does not test a live site. It does not prove a password works. It does not judge the design of login. It can miss a secret type it has no rule for. A clean report is not proof the project is safe."],
  ["How do I read a result?", "Open vigilsutra-report/report.html. Start with the first plain sentence. Then look at the high rows. Each row names a rule, a file, and a line. The value of a secret is replaced with [REDACTED]. Run vigilsutra explain and the rule id to read the fix."],
  ["What is a false positive?", "A false positive is a row that looks like a problem but is not one. A test password in a sample file is a common case. Read the line. If it is not a real secret, record a waiver with your name and a date. Do not delete a real key and call it fixed."],
  ["How do I fix the top three?", "Fix the first high row, then the next, then the next. For a setting, edit the file or preview with vigilsutra fix . For a leaked key, rotate it at the provider first. Then run vigilsutra verify against the earlier results file."],
  ["How do I use it in CI?", "Add a job that runs npx vigilsutra audit . --fail-on high. Pin the version. Give the job read access to the code. On a pull request you can also ask for one comment. The CI page shows a full example. A fork cannot post that comment."],
  ["Does CI see new vulnerabilities?", "Yes, when you use the GitHub Action. Before the scan it downloads the signed hourly file from this project, checks it, and imports it. The scan then matches that file to the lockfiles in your folder. The scan itself does not go online. A local command uses the copy shipped in the package until you import a newer file."],
  ["How do I report a bug?", "Open a GitHub issue and pick the form. Use a tiny example and fake values only. Never paste a real key. If the bug is in VigilSutra itself and an attacker could use it, follow SECURITY.md instead of a public issue."],
  ["Do I need an account or an API key?", "No. You need Node.js 20 or newer. There is no sign-in. The scan does not call an AI model. An AI assistant can run the command for you, but that part is optional."],
  ["Does it attack live systems?", "No. It only reads files you point it at. It does not log in to servers. It does not try passwords. It does not change a file unless you pass --apply to the fix command."],
  ["Which files does it understand?", "Secret checks read any text file. Code checks cover JavaScript and TypeScript. They also cover Python. Config checks cover Docker, Kubernetes, Terraform, and GitHub Actions. They also cover AI helper files. Other languages get the secret checks only."],
  ["Why does a row say potential?", "Potential means the pattern matched, and a person still needs to confirm it. The tool cannot always prove the value is used. Confirmed means the shape of the secret is enough on its own. Read the line before you treat a potential row as real."],
  ["Will it find a secret I already deleted?", "It can. It reads old git objects without running git, until it hits the time limit. A file bigger than 1 MiB is skipped. Deleting the line does not undo a leak. If a key was ever committed, rotate it."],
  ["What do I do when it finds a key?", "Rotate or revoke the key at the provider first. Then remove it from the file and from history if you can. Put the new value in an environment variable or a secret store. Editing the line alone does not close the leak."],
  ["How do I hide a finding I accept?", "Use the smallest exception you can. A baseline hides what exists today. A waiver hides one rule on one path until a date. A past date does not hide it. Turning a rule off hides it for the whole project."],
  ["Can I reuse a Gitleaks setup?", "Yes. Run vigilsutra import on the Gitleaks file, a detect-secrets baseline, or a TruffleHog config. It writes new files. It never overwrites, and it never runs a command from those files. It lists what it could not carry over."],
  ["What does the secret benchmark measure?", "VigilSutra found every made-up secret in the small set. Gitleaks, TruffleHog, Kingfisher, and detect-secrets also ran. See the table. This is not a score on real code."],
  ["Can it comment on a pull request?", "Yes. The GitHub Action keeps one comment and edits it on the next push. The comment names rules and files. It does not include the secret. The job needs pull-requests write. Without that right, the text goes to the job summary."],
  ["What do the exit codes mean?", "0 means nothing reached the fail level. 1 means a finding did, or verify saw a new one. 2 means a bad flag or a bad policy file. 3 means the scan stopped early and fail-on was set. 4 means a bug inside the tool. Please report code 4."],
  ["Why did it scan zero files?", "Every file was ignored, too large, or not text. Read the skip counts on the summary line. A project policy of star-star ignores everything. Try --no-policy to see if that policy is the cause."],
  ["The command was not found. What now?", "The shell cannot see the program. Use npx vigilsutra so npm runs it. Or install Node.js 20 or newer and open a new terminal. On a git hook, the hook may have a shorter PATH than your terminal."],
  ["Does it follow links on Windows?", "No. It does not follow file links. That is on purpose, so a link cannot make the scan read a file outside the folder you named."],
  ["Is this a compliance certificate?", "No. It does not claim a standard, a law, or an audit badge. CWE numbers are labels to help you read. They are not a control mapping. The tool is not legal advice."],
  ["What does the Scorecard badge mean?", "The badge at the top of the README grades this repository. It does not grade your code. On 14 December 2026 the grade was 7.2. A weekly job fails if the grade or a named check goes down. A higher grade is fine. Eight is not required. Your own scan does not call that job."],
  ["Who maintains it?", "Vatsal Shah maintains it. The license is Apache-2.0. There is no warranty. Report a product bug with a GitHub issue. Report a vulnerability in this tool through SECURITY.md."],
  ["What will it not change on disk?", "A normal scan only writes the report folder, and that folder is gitignored. vigilsutra fix prints a preview and writes nothing until you pass --apply. It never deletes a secret. It never rewrites a key into a safe value."]
];

export const GLOSSARY = [
  ["Baseline", "A saved list of finding ids you accept for now, so later scans report only new ones.", "You run baseline on an old repo so the pull request fails only on new rows."],
  ["Confidence", "How sure the rule is that the match is real: high, medium, or low.", "A high confidence secret shape is more sure than a medium one."],
  ["Confirmed", "The evidence alone settles the row, for example a token in a known shape.", "A real-looking GitHub token shape can be confirmed."],
  ["CWE", "A public list of weakness types. Shown so you can read more. Not a control mapping.", "CWE-798 means a hard-coded password in that public list."],
  ["Exit code", "The number the command returns to the shell when it stops.", "A CI job treats exit code 1 as a failed build."],
  ["False positive", "A row that is not a real problem.", "A password in a tutorial file can be a false positive."],
  ["Finding", "One row: a rule, a file, a line, and how sure the tool is.", "One privileged container is one finding."],
  ["Fingerprint", "A stable id for a finding that ignores the line number and the secret value.", "Moving a line down does not create a new fingerprint."],
  ["History", "Older git objects the scan reads without running the git program.", "A deleted key can still show up in history."],
  ["Potential", "A pattern match that a person must confirm.", "eval in a sample server is often potential, not confirmed."],
  ["Redaction", "Replacing a secret value with [REDACTED] before any output.", "The report shows the variable name and [REDACTED], not the password."],
  ["Rule", "One check with an id, a fix, and a note about when it is a false positive.", "VS-K8S-001 is the rule for a privileged container."],
  ["SARIF", "A file format GitHub code scanning can upload.", "The CI job writes vigilsutra.sarif and uploads it."],
  ["Severity", "How bad the finding would be if it is real: critical, high, medium, low, or info.", "A leaked key is usually high or critical."],
  ["Waiver", "A dated exception for one rule on one path.", "A waiver can name you and an end date."],
  ["Report folder", "The vigilsutra-report directory the scan writes for people to open.", "report.html in that folder is the page you read first."]
];

export const ROLES = [
  ["You write the code", "Run npx vigilsutra report . before you push. Open the report and fix the first high row, or record a waiver with your name and a date. Rotate a real key at the provider before you delete the line."],
  ["You review a pull request", "Read the one VigilSutra comment. It names rules and files. It does not include secret values. A comment with no rows is not a security certificate. Ask the author to rotate any key the scan found."],
  ["You own the repository", "Keep main protected. Pin third-party actions to a commit. Do not publish a report from a private repository. The report has paths and redacted excerpts. Rotate keys the scan finds, and do not treat a clean run as done."]
];

export const TROUBLE = [
  ["Command not found", "Use npx vigilsutra, or install Node.js 20 or newer and open a new terminal."],
  ["Hook cannot find the command", "The hook has a short PATH. Call the program by its full path, or install it where the hook can see it."],
  ["Scanned 0 files", "Files were ignored, too large, or not text. Try --no-policy if a policy ignores everything."],
  ["The scan stopped early", "It hit a time or size limit. Narrow the folder, or raise the limit. With --fail-on, an early stop exits 3."],
  ["Exit code 1", "A finding reached the fail level, or verify saw something new."],
  ["Exit code 2", "A flag, a policy file, or another input was not valid."],
  ["Exit code 3", "The scan did not finish and --fail-on was set, so the job must not pass."],
  ["Exit code 4", "The tool hit an internal error. Report it with SECURITY.md if it is sensitive, otherwise open an issue. Use fake values."],
  ["A row you disagree with", "Run vigilsutra explain and the rule id. Then baseline it or waive it if it is truly safe."],
  ["Windows file links", "Links are not followed. That is on purpose."]
];

function sampleFromStart() {
  const text = readFileSync(join(ROOT, "site", "pages", "01-start.md"), "utf8");
  const block = /```term vigilsutra report examples\/intentionally-insecure\n([\s\S]*?)```/.exec(text);
  if (!block) throw new Error("sample terminal block missing from site/pages/01-start.md");
  return block[1].replace(/\n$/, "");
}

export function wordsOf(text) {
  return text.replace(/<[^>]+>/g, " ").replace(/[^A-Za-z0-9'+-]+/g, " ").split(/\s+/).filter(Boolean);
}

function syllables(word) {
  const w = word.toLowerCase().replace(/[^a-z]/g, "");
  if (w.length <= 3) return 1;
  const core = w.replace(/(?:[^laeiouy]es|ed|[^laeiouy]e)$/, "").replace(/^y/, "");
  const groups = core.match(/[aeiouy]{1,2}/g);
  return Math.max(1, groups ? groups.length : 1);
}

export function gradeOf(text) {
  const words = wordsOf(text);
  const sentences = text.split(/[.!?]+/).map((s) => s.trim()).filter(Boolean);
  if (!words.length || !sentences.length) return 0;
  const syl = words.reduce((n, w) => n + syllables(w), 0);
  return 0.39 * (words.length / sentences.length) + 11.8 * (syl / words.length) - 15.59;
}

export function problems() {
  const out = [];
  if (FAQ.length < 25) out.push(`FAQ has ${FAQ.length} questions; need 25`);
  const seen = new Set();
  for (const [q, a] of FAQ) {
    if (seen.has(q)) out.push(`duplicate question: ${q}`);
    seen.add(q);
    const n = wordsOf(a).length;
    if (n > MAX_WORDS) out.push(`${q} has ${n} words`);
    const g = gradeOf(a);
    if (g > MAX_GRADE) out.push(`${q} reads at grade ${g.toFixed(1)}`);
    for (const ban of BANNED) {
      if (new RegExp(`\\b${ban}\\b`, "i").test(a) || new RegExp(`\\b${ban}\\b`, "i").test(q)) out.push(`${q} uses ${ban}`);
    }
  }
  for (const [term, meaning, example] of GLOSSARY) {
    if (wordsOf(meaning).length > 40) out.push(`glossary ${term} meaning is long`);
    if (!example) out.push(`glossary ${term} has no example`);
  }
  for (const [title, body] of ROLES) {
    if (wordsOf(body).length > MAX_WORDS) out.push(`role ${title} is over ${MAX_WORDS} words`);
  }
  return out;
}

const FAQ_GROUPS = [
  ["Basics", ["What is VigilSutra?", "Do I need an account or an API key?", "Does it send my code anywhere?", "Does it attack live systems?"]],
  ["Reading results", ["How do I read a result?", "What is a false positive?", "Why does a row say potential?", "What do the exit codes mean?"]],
  ["Fixing and CI", ["How do I fix the top three?", "What do I do when it finds a key?", "How do I use it in CI?", "Does CI see new vulnerabilities?", "Can it comment on a pull request?", "How do I hide a finding I accept?", "Can I reuse a Gitleaks setup?"]],
  ["Coverage and limits", ["What will it not find?", "Which files does it understand?", "Will it find a secret I already deleted?", "What does the secret benchmark measure?", "Is this a compliance certificate?", "What does the Scorecard badge mean?", "What will it not change on disk?"]],
  ["Troubleshooting", ["Why did it scan zero files?", "The command was not found. What now?", "Does it follow links on Windows?", "How do I report a bug?", "Who maintains it?"]]
];

function details(q, a) {
  return `<details class="q"><summary>${q}</summary><div class="q-body"><p>${a}</p></div></details>`;
}

function faqLookup() {
  const map = new Map(FAQ);
  const grouped = new Set(FAQ_GROUPS.flatMap(([, qs]) => qs));
  for (const [q] of FAQ) {
    if (!grouped.has(q)) throw new Error(`FAQ question missing from FAQ_GROUPS: ${q}`);
  }
  for (const q of grouped) {
    if (!map.has(q)) throw new Error(`FAQ_GROUPS unknown question: ${q}`);
  }
  return map;
}

function faqBody() {
  return FAQ.map(([q, a]) => details(q, a)).join("\n\n");
}

function faqSiteBody() {
  const map = faqLookup();
  const groups = FAQ_GROUPS.map(([title, qs]) => {
    const items = qs.map((q) => details(q, map.get(q))).join("\n");
    return `<div class="faq-group" data-faq-group>\n<h2>${title}</h2>\n${items}\n</div>`;
  }).join("\n");
  return `<div class="faq-toolbar">
<label class="visually-hidden" for="faq-filter">Filter questions</label>
<input class="faq-filter" id="faq-filter" type="search" placeholder="Filter questions…" autocomplete="off" enterkeyhint="search">
<span class="faq-count" id="faq-count" aria-live="polite"></span>
</div>
<div class="faq" id="faq">
${groups}
</div>`;
}

export function pageFaq() {
  return `<!--meta nav="FAQ" group="Trust" desc="Short answers. Each answer is under 80 words. The same text is in the README."-->
# FAQ

<p class="lead">Short answers. The same words are in the README. The questions work with JavaScript turned off.</p>

${faqSiteBody()}
`;
}

export function pageGlossary() {
  const blocks = GLOSSARY.map(([term, meaning, example]) => `## ${term}\n\n${meaning}\n\nExample: ${example}\n`).join("\n");
  return `<!--meta nav="Glossary" group="Trust" desc="Each term in one plain sentence, plus an example."-->
# Glossary

<p class="lead">One sentence each, then an example. These words show up in the reports.</p>

${blocks}`;
}

export function pageRoles() {
  const blocks = ROLES.map(([title, body]) => `## ${title}\n\n${body}\n`).join("\n");
  return `<!--meta nav="Roles" group="Learn" desc="One short screen each for the author, the reviewer, and the owner."-->
# Roles

<p class="lead">Three jobs. One screen each. A clean scan is not a certificate.</p>

${blocks}`;
}

export function pageTutorial() {
  return `<!--meta nav="First 15 minutes" group="Learn" desc="Scan the sample project, read one row, preview a fix, and compare."-->
# First 15 minutes

<p class="lead">You will scan the sample that ships in this repository, read one row, preview a fix, and compare. Nothing leaves your machine. The numbers below are the shortened sample already printed on the five-minute page. They are not a new measurement.</p>

## Minutes 0 to 3: get the sample

You need Node.js 20 or newer.

\`\`\`bash
git clone https://github.com/shahvatsalofficial/vigilsutra.git
cd vigilsutra
npx vigilsutra report examples/intentionally-insecure
\`\`\`

## Minutes 3 to 7: read the summary

\`\`\`term vigilsutra report examples/intentionally-insecure
${sampleFromStart()}
\`\`\`

The password is shown as [REDACTED]. Open vigilsutra-report/report.html and start with the first sentence.

## Minutes 7 to 11: explain one row

\`\`\`bash
npx vigilsutra explain VS-K8S-001
\`\`\`

The text says when the row is real and when it is a false positive.

## Minutes 11 to 15: preview a fix and compare

\`\`\`bash
npx vigilsutra fix examples/intentionally-insecure
npx vigilsutra audit examples/intentionally-insecure --format json --out before.json --no-report
\`\`\`

fix writes nothing until you pass --apply. It will not delete a secret. After you edit a file, run:

\`\`\`bash
npx vigilsutra verify examples/intentionally-insecure --previous before.json
\`\`\`

"No longer detected" means the rule stopped matching. Read the edit. For a real key, rotate it at the provider.
`;
}

export function pageTrouble() {
  const rows = TROUBLE.map(([see, doThis]) => `| ${see} | ${doThis} |`).join("\n");
  return `<!--meta nav="Troubleshooting" group="Learn" desc="What the message means, and the plain fix. Includes the exit codes."-->
# Troubleshooting

<p class="lead">Match the message, then do the plain fix. Exit codes are the same numbers the command returns.</p>

| You see | What to do |
|---|---|
${rows}

The full command list is on the [CLI page](cli.md).
`;
}

export function plainDoc() {
  const gloss = GLOSSARY.map(([t, m, e]) => `## ${t}\n\n${m}\n\nExample: ${e}\n`).join("\n");
  const roles = ROLES.map(([t, b]) => `## ${t}\n\n${b}\n`).join("\n");
  const trouble = TROUBLE.map(([s, d]) => `- **${s}.** ${d}`).join("\n");
  return `# Plain language

Generated by \`node docs/gen-plain.mjs\`. The same FAQ is in the README and on the docs site.

This file is the copy for a third page. shahvatsal.com was not updated from this generator.

## FAQ

${faqBody()}

## Glossary

${gloss}
## Roles

${roles}
## Troubleshooting

${trouble}
`;
}

function ruleCount() {
  const text = readFileSync(join(ROOT, "docs", "rules.md"), "utf8");
  const n = text.split("\n").filter((line) => /^\| VS-/.test(line)).length;
  if (n < 1) throw new Error("docs/rules.md has no rule rows");
  return n;
}

export function files() {
  const n = ruleCount();
  let readme = readFileSync(join(ROOT, "README.md"), "utf8");
  readme = readme.replace(/applies (?:the )?\d+ (?:deterministic|implemented) rules/, `applies the ${n} implemented rules`);
  // One line per question keeps the README short; the docs site has the same text with a glossary.
  const oneLine = FAQ.map(([q, a]) => `<details><summary>${q}</summary>${a}</details>`).join("\n");
  const faqMd = `## FAQ\n\nShort answers; each is under 80 words. The same words, a glossary and a troubleshooting page are on the [docs site](https://shahvatsalofficial.github.io/vigilsutra/faq.html).\n\n${oneLine}\n`;
  if (!readme.includes("## FAQ\n")) throw new Error("README has no FAQ heading");
  if (!readme.includes("## Limitations (please read)")) throw new Error("README has no Limitations heading");
  readme = readme.replace(/## FAQ\n[\s\S]*?\n## Limitations \(please read\)/, `${faqMd}\n## Limitations (please read)`);
  return new Map([
    ["README.md", readme],
    ["docs/plain-language.md", plainDoc()],
    ["site/pages/12-faq.md", pageFaq()],
    ["site/pages/13-glossary.md", pageGlossary()],
    ["site/pages/14-roles.md", pageRoles()],
    ["site/pages/15-first-15.md", pageTutorial()],
    ["site/pages/16-troubleshooting.md", pageTrouble()]
  ]);
}

function main() {
  const found = problems();
  if (found.length) {
    console.error(found.join("\n"));
    process.exit(1);
  }
  const check = process.argv.includes("--check");
  let drift = 0;
  for (const [rel, next] of files()) {
    const path = join(ROOT, rel);
    let prev = null;
    try { prev = readFileSync(path, "utf8"); } catch { prev = null; }
    if (prev === next) continue;
    if (check) {
      console.error(`${rel} is out of date. Run: node docs/gen-plain.mjs`);
      drift++;
    } else writeFileSync(path, next);
  }
  if (drift) process.exit(1);
  console.log(check ? "plain language is up to date" : "wrote plain-language files");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
