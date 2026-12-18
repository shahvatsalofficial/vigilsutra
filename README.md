<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-horizontal-dark.svg">
  <img src="assets/brand/logo-horizontal-light.svg" alt="VigilSutra AI logo: a green shield with an eye" width="320">
</picture>

# VigilSutra AI

**Inspect Everything. Expose Risks. Protect What Matters.**

Open-source, **offline-first security and privacy auditor** for your codebase, with portable **AI agent skills** (Claude Code today).
Finds hardcoded secrets, risky GitHub Actions, Docker / Kubernetes / Terraform misconfigurations, injection patterns and unsafe AI-agent setups, then writes **redacted, evidence-based reports** in SARIF, JSON, Markdown and HTML.

[![CI](https://github.com/shahvatsalofficial/vigilsutra/actions/workflows/test.yml/badge.svg)](https://github.com/shahvatsalofficial/vigilsutra/actions/workflows/test.yml)
[![Secret corpus benchmark](https://github.com/shahvatsalofficial/vigilsutra/actions/workflows/benchmark-secrets.yml/badge.svg)](https://github.com/shahvatsalofficial/vigilsutra/actions/workflows/benchmark-secrets.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/shahvatsalofficial/vigilsutra/badge)](https://scorecard.dev/viewer/?uri=github.com/shahvatsalofficial/vigilsutra)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17570/badge)](https://www.bestpractices.dev/en/projects/17570)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/vigilsutra.svg)](https://www.npmjs.com/package/vigilsutra)
![Node >=20](https://img.shields.io/badge/node-%3E%3D20-339933)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![No telemetry](https://img.shields.io/badge/telemetry-none-brightgreen)
![Works offline](https://img.shields.io/badge/works-offline-brightgreen)

</div>

> Created by **[Vatsal Shah](https://shahvatsal.com)**. Status: **v0.27.1**. Everything marked *Implemented* is covered by automated tests in this repo. Read the [limits](#limitations-please-read) before you rely on it. The [OpenSSF Best Practices](https://www.bestpractices.dev/en/projects/17570) form is in progress. Passing is not awarded. Silver is not awarded. Gold is not claimed. The Scorecard floor is 7.2 from the public result on 2026-12-14. A drop fails. A score of 8 is not required.

**Contents:** [What it is](#what-it-is-and-who-it-is-for) · [Run it](#run-it-in-60-seconds) · [What it checks](#what-it-checks) · [How it works](#how-it-works) · [Trust](#why-you-can-trust-it) · [Scorecard](#scorecard-floor) · [CI](#use-it-in-ci) · [Reports](#reports) · [Limits](#limitations-please-read) · [FAQ](#faq) · [Contributing](#contributing-security-license)

## What it is and who it is for

VigilSutra AI (command: `vigilsutra`) is a **security and privacy audit** for source repositories. You point it at a folder. It reads the files **on your machine, read-only**, applies the 124 implemented rules, and tells you what it found, where, how sure it is, and how to fix and re-check it.

It is for developers, small teams and reviewers who want a **private first pass with no account, no API key and no network**. It also works as a CI gate and as a tool an AI coding assistant can drive. It will **not** test a live site, prove a secret is still valid, or replace a code review. See the [limits](#limitations-please-read).

## Run it in 60 seconds

Needs Node.js 20 or newer.

```bash
npx vigilsutra audit .
```

That prints a summary and writes `vigilsutra-report/report.html` (open it in a browser) and `report.md`, plus `results.json` and `results.sarif`. Real output from the demo project in this repo, which has deliberate flaws and only fake values:

```text
HIGH     VS-K8S-001  Kubernetes container runs privileged
         deployment.yaml:13  [confirmed, confidence high]
         evidence: privileged: true
HIGH     VS-CODE-001  Dynamic code execution (eval / new Function / exec)
         server.js:7  [potential, confidence medium]
         evidence: eval(req.body.expr);
MEDIUM   VS-SECRET-004  Hardcoded credential assigned to a secret-named variable
         server.js:3  [potential, confidence medium]
         evidence: const db_password = "[REDACTED]";

Summary: 0 critical, 8 high, 5 medium, 2 low, 1 info
```

![Terminal output of vigilsutra auditing the intentionally insecure demo (real output)](docs/assets/demo.svg)

Other ways to run it:

| Way | Command |
|---|---|
| Install | `npm install -g vigilsutra` then `vigilsutra audit .` |
| CI gate | `npx vigilsutra audit . --fail-on high` (exit 1 on high or critical) |
| Docker | `docker build -t vigilsutra .` then run with `--network none`, see [reference](docs/reference.md#docker) |
| GitHub Action | `uses: shahvatsalofficial/vigilsutra@<commit sha>`, see [CI](#use-it-in-ci) |
| Pre-commit | `vigilsutra init --hook` |
| Editor | `vigilsutra lsp` (Language Server) |
| Try the demo | `git clone` this repo, then `vigilsutra audit examples/intentionally-insecure` |

Sample reports: [HTML](examples/sample-reports/insecure-demo.html) · [Markdown](examples/sample-reports/insecure-demo.md) · [SARIF](examples/sample-reports/insecure-demo.sarif) · [JSON](examples/sample-reports/insecure-demo.json). The matching clean project is [examples/secure-config](examples/secure-config). New here? The [first 15 minutes](https://shahvatsalofficial.github.io/vigilsutra/first-15.html) walk through a scan step by step.

## What it checks

| Area | What it looks for |
|---|---|
| Secrets | Cloud and API keys, tokens, private keys, hardcoded passwords, tracked `.env` files, and the same in git history |
| Code | Injection, unsafe deserialization, disabled TLS checks, weak hashes and cookies (JavaScript, TypeScript, Python, Go, Java, Kotlin, PHP, Ruby, C#; line patterns) |
| CI/CD | Unpinned actions, `pull_request_target` checkouts, broad permissions, injection in workflows |
| Infrastructure | Terraform, CloudFormation, Bicep, Kubernetes, Docker Compose and database settings |
| Containers | Dockerfile rules and `docker save` image files, offline |
| Supply chain | Manifests, lockfiles, an offline advisory snapshot, malicious packages, end of life |
| AI agents | Prompt-injection text, hidden Unicode, disabled approvals, unpinned MCP servers |
| Privacy | Personal data in logs, trackers, missing `SECURITY.md` |
| Response | Exposure steps, daily brief, local questions, MCP server, VEX, signed evidence bundles |

Every rule, with its fix and known false positives: [docs/rules.md](docs/rules.md). Every command and flag: [CLI reference](https://shahvatsalofficial.github.io/vigilsutra/cli.html) and [docs/reference.md](docs/reference.md).

## How it works

```text
your folder ──► read-only scan ──► findings (redacted) ──► report.html / md / json / sarif
                 no network          rule id, file, line,      baseline, waivers, --fail-on
                 no code run         confidence, fix
```

- **Audit** is offline. It never opens a connection and never runs your code.
- **Intel** (advisory data, end-of-life dates, known-exploited lists) is a signed file you import yourself, for example on a USB stick. See [air-gapped use](docs/air-gap.md).
- **Your AI assistant** is optional. The CLI needs no model; the skills let your IDE's own model reason over the redacted results.

## Why you can trust it

| Claim | How it is backed |
|---|---|
| Offline, no telemetry | `src/` imports no network module; a test fails the build if that changes. Zero runtime dependencies. Check it yourself: `vigilsutra doctor --prove-offline .` |
| Read-only, never runs your code | A test compares the project tree before and after a scan; no child process is used |
| Secrets never printed | A test plants secrets and asserts none appear in any output format |
| Hostile repositories cannot steer it | Symlinks are not followed, report HTML is escaped with a strict policy, instructions inside scanned files are only findings |
| Releases are verifiable | npm provenance, SBOM, `SHA256SUMS` and a signed build attestation ([how to check](docs/releasing.md#verify-a-download)). Git tags are not signed. |
| OpenSSF Best Practices | Form [17570](https://www.bestpractices.dev/en/projects/17570) is in progress. Gold is not claimed. |
| Scorecard floor | Public grade 7.2 on 2026-12-14. The weekly job fails if the grade or a named check drops. A higher grade passes. 8 is not required. [Floor](docs/scorecard.md). |
| Logo | The Drive kit, on this page and on GitHub Pages. Rules: [brand](docs/brand.md). |
| No fake certainty | Pattern matches are `potential`; only conclusive evidence is `confirmed`; no "secure" or "compliant" verdicts |

Evidence with dates and caveats: [docs/assurance](docs/assurance/README.md). Models: [security](docs/security-model.md), [threat](docs/threat-model.md), [privacy](docs/privacy-model.md), [PRIVACY.md](PRIVACY.md).

## Scorecard floor

The badge at the top grades this repository. It does not grade the folder you scan. On 2026-12-14 the public grade was **7.2**. A weekly job fails if that grade, or any named check, goes down. A higher grade is allowed. A grade of 8 is not required. Copy [examples/github-actions/scorecard-floor.yml](examples/github-actions/scorecard-floor.yml). The numbers and the open checks are in [docs/scorecard.md](docs/scorecard.md). Your scan does not call Scorecard and does not send your code anywhere.

## Use it in CI

```yaml
name: security
on: [pull_request]
permissions:
  contents: read
jobs:
  vigilsutra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
      - run: npx --yes vigilsutra@0.27.1 audit . --format sarif --out vigilsutra.sarif --fail-on high --no-report
```

- **Latest known vulnerabilities in CI:** the hourly `intel` workflow rebuilds a signed bundle from OSV, CISA KEV, FIRST EPSS and endoflife.date and stores it on the `intel-latest` release (and `intel-data` branch). The [reusable workflow](docs/ci-cd.md#reusable-workflow-and-weekly-run) and the Action download that bundle by default (`intel: true`), verify hash + signature, and import it before the scan. The scan matches that bundle to the lockfiles in the folder and does not open a connection. Local `npx vigilsutra audit` stays offline on the package snapshot until you `vigilsutra intel import` a downloaded bundle. Set `intel: false` to skip the download in CI.
- **One pull request comment**, edited on each push: set `comment: "true"` on the Action. **One line** for many repositories: the reusable workflow, plus a weekly template.
- **GitLab, pre-commit, baselines, only-what-changed scans** and exit codes: [docs/ci-cd.md](docs/ci-cd.md).
- **Moving from Gitleaks, detect-secrets or TruffleHog?** `vigilsutra import .gitleaks.toml` carries over what it can: [guide](docs/migrating.md).

## Reports

| Format | Flag | Use |
|---|---|---|
| Text | default | Reading in a terminal |
| HTML | `--format html` | Sharing; `--theme auto\|light\|dark\|mix` |
| Markdown | `--format markdown` | Pull request or wiki |
| JSON | `--format json` | Scripts |
| SARIF | `--format sarif` | GitHub code scanning |
| CSV, JUnit, GitLab, CodeClimate | `--format csv\|junit\|gitlab\|codeclimate` | Other systems |

Reports can hold file paths and redacted excerpts. Do not publish them for private repositories.

## FAQ

Short answers; each is under 80 words. The same words, a glossary and a troubleshooting page are on the [docs site](https://shahvatsalofficial.github.io/vigilsutra/faq.html).

<details><summary>What is VigilSutra?</summary>VigilSutra is a command you run on a folder of code. It reads the files on your computer. It lists secrets and risky settings it knows how to spot. It also says how to check the fix. It does not send the files anywhere.</details>
<details><summary>Does it send my code anywhere?</summary>No. The scan makes no network request. It does not phone home, and it does not count how you use it. A test checks this. If you paste a report into an AI chat, that chat's own rules apply. Share the redacted results file, not the source.</details>
<details><summary>What will it not find?</summary>It will not find every bug. It does not test a live site. It does not prove a password works. It does not judge the design of login. It can miss a secret type it has no rule for. A clean report is not proof the project is safe.</details>
<details><summary>How do I read a result?</summary>Open vigilsutra-report/report.html. Start with the first plain sentence. Then look at the high rows. Each row names a rule, a file, and a line. The value of a secret is replaced with [REDACTED]. Run vigilsutra explain and the rule id to read the fix.</details>
<details><summary>What is a false positive?</summary>A false positive is a row that looks like a problem but is not one. A test password in a sample file is a common case. Read the line. If it is not a real secret, record a waiver with your name and a date. Do not delete a real key and call it fixed.</details>
<details><summary>How do I fix the top three?</summary>Fix the first high row, then the next, then the next. For a setting, edit the file or preview with vigilsutra fix . For a leaked key, rotate it at the provider first. Then run vigilsutra verify against the earlier results file.</details>
<details><summary>How do I use it in CI?</summary>Add a job that runs npx vigilsutra audit . --fail-on high. Pin the version. Give the job read access to the code. On a pull request you can also ask for one comment. The CI page shows a full example. A fork cannot post that comment.</details>
<details><summary>Does CI see new vulnerabilities?</summary>Yes, when you use the GitHub Action. Before the scan it downloads the signed hourly file from this project, checks it, and imports it. The scan then matches that file to the lockfiles in your folder. The scan itself does not go online. A local command uses the copy shipped in the package until you import a newer file.</details>
<details><summary>How do I report a bug?</summary>Open a GitHub issue and pick the form. Use a tiny example and fake values only. Never paste a real key. If the bug is in VigilSutra itself and an attacker could use it, follow SECURITY.md instead of a public issue.</details>
<details><summary>Do I need an account or an API key?</summary>No. You need Node.js 20 or newer. There is no sign-in. The scan does not call an AI model. An AI assistant can run the command for you, but that part is optional.</details>
<details><summary>Does it attack live systems?</summary>No. It only reads files you point it at. It does not log in to servers. It does not try passwords. It does not change a file unless you pass --apply to the fix command.</details>
<details><summary>Which files does it understand?</summary>Secret checks read any text file. Code checks cover JavaScript and TypeScript. They also cover Python. Config checks cover Docker, Kubernetes, Terraform, and GitHub Actions. They also cover AI helper files. Other languages get the secret checks only.</details>
<details><summary>Why does a row say potential?</summary>Potential means the pattern matched, and a person still needs to confirm it. The tool cannot always prove the value is used. Confirmed means the shape of the secret is enough on its own. Read the line before you treat a potential row as real.</details>
<details><summary>Will it find a secret I already deleted?</summary>It can. It reads old git objects without running git, until it hits the time limit. A file bigger than 1 MiB is skipped. Deleting the line does not undo a leak. If a key was ever committed, rotate it.</details>
<details><summary>What do I do when it finds a key?</summary>Rotate or revoke the key at the provider first. Then remove it from the file and from history if you can. Put the new value in an environment variable or a secret store. Editing the line alone does not close the leak.</details>
<details><summary>How do I hide a finding I accept?</summary>Use the smallest exception you can. A baseline hides what exists today. A waiver hides one rule on one path until a date. A past date does not hide it. Turning a rule off hides it for the whole project.</details>
<details><summary>Can I reuse a Gitleaks setup?</summary>Yes. Run vigilsutra import on the Gitleaks file, a detect-secrets baseline, or a TruffleHog config. It writes new files. It never overwrites, and it never runs a command from those files. It lists what it could not carry over.</details>
<details><summary>What does the secret benchmark measure?</summary>VigilSutra found every made-up secret in the small set. Gitleaks, TruffleHog, Kingfisher, and detect-secrets also ran. See the table. This is not a score on real code.</details>
<details><summary>Can it comment on a pull request?</summary>Yes. The GitHub Action keeps one comment and edits it on the next push. The comment names rules and files. It does not include the secret. The job needs pull-requests write. Without that right, the text goes to the job summary.</details>
<details><summary>What do the exit codes mean?</summary>0 means nothing reached the fail level. 1 means a finding did, or verify saw a new one. 2 means a bad flag or a bad policy file. 3 means the scan stopped early and fail-on was set. 4 means a bug inside the tool. Please report code 4.</details>
<details><summary>Why did it scan zero files?</summary>Every file was ignored, too large, or not text. Read the skip counts on the summary line. A project policy of star-star ignores everything. Try --no-policy to see if that policy is the cause.</details>
<details><summary>The command was not found. What now?</summary>The shell cannot see the program. Use npx vigilsutra so npm runs it. Or install Node.js 20 or newer and open a new terminal. On a git hook, the hook may have a shorter PATH than your terminal.</details>
<details><summary>Does it follow links on Windows?</summary>No. It does not follow file links. That is on purpose, so a link cannot make the scan read a file outside the folder you named.</details>
<details><summary>Is this a compliance certificate?</summary>No. It does not claim a standard, a law, or an audit badge. CWE numbers are labels to help you read. They are not a control mapping. The tool is not legal advice.</details>
<details><summary>What does the Scorecard badge mean?</summary>The badge at the top of the README grades this repository. It does not grade your code. On 14 December 2026 the grade was 7.2. A weekly job fails if the grade or a named check goes down. A higher grade is fine. Eight is not required. Your own scan does not call that job.</details>
<details><summary>Who maintains it?</summary>Vatsal Shah maintains it. The license is Apache-2.0. There is no warranty. Report a product bug with a GitHub issue. Report a vulnerability in this tool through SECURITY.md.</details>
<details><summary>What will it not change on disk?</summary>A normal scan only writes the report folder, and that folder is gitignored. vigilsutra fix prints a preview and writes nothing until you pass --apply. It never deletes a secret. It never rewrites a key into a safe value.</details>

## Limitations (please read)

VigilSutra is a defensive review aid, not a pentest tool, certification service or substitute for human review. It uses pattern rules and does not follow data through a whole program. Recall (how many real problems it misses) has not been measured by anyone independent. It finds secret formats, not whether a secret still works. It is one layer: use it with Gitleaks or TruffleHog, Semgrep or CodeQL, and Trivy or Grype ([how it compares](docs/reference.md#how-it-fits-with-other-tools)). The full list of what it does not detect is [docs/limits.md](docs/limits.md).

## Legal and responsible use

Audit only code and systems you own or may review. Apache-2.0, provided "as is" with no warranty. Not legal or compliance advice, and not affiliated with OWASP, NIST, MITRE, GitHub, Anthropic or any scanner vendor. Details: [docs/legal.md](docs/legal.md).

## Contributing, security, license

- [CONTRIBUTING.md](CONTRIBUTING.md) · [GOVERNANCE.md](GOVERNANCE.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [ROADMAP.md](ROADMAP.md) · [docs/rule-authoring.md](docs/rule-authoring.md) · [CHANGELOG.md](CHANGELOG.md)
- Cite this project with [CITATION.cff](CITATION.cff).
- Author and maintainer: **[Vatsal Shah](https://shahvatsal.com)** · [shahvatsal.com](https://shahvatsal.com) ([@shahvatsalofficial](https://github.com/shahvatsalofficial)).
- Found a bug or false positive? [Open an issue](https://github.com/shahvatsalofficial/vigilsutra/issues/new/choose). Found a vulnerability in VigilSutra? Follow [SECURITY.md](SECURITY.md).

<sub>Keywords: security scanner, secret scanning, hardcoded secrets detection, SAST, DevSecOps, GitHub Actions security, Docker security, Kubernetes security, Terraform security, SARIF, privacy audit, AI agent security, MCP security, prompt injection, Claude Code skills, offline security tool, open source security audit CLI.</sub>
