# Changelog

## 0.27.1 - 2026-12-18

### Read before upgrading

- No scan-rule change. `vigilsutra --version` prints 0.27.1.
- A local `vigilsutra audit` still does not open a connection. For fresh CVEs in CI, keep Action/reusable `intel: true` (default): the job downloads the signed `intel-latest` bundle that the hourly Actions job stores on GitHub. Local `npx` keeps the package snapshot until you run `vigilsutra intel import`.

### Changes

- CI: pin `github/codeql-action` from 4.39.5 to 4.39.7 (`536ab0cf…`) for GHSA-r4rr-x8p7-qv2x. Sync example Scorecard workflow. Scorecard-floor test now reads the upload-sarif pin from `.github/workflows/scorecard.yml` so Dependabot pin bumps stop failing on a hardcoded SHA.
- CI: pin `actions/setup-node` from 7.1.0 to 7.2.0 across workflows (Dependabot pull request 88).
- Docs site cookie consent copy stayed plain language from pull request 101; that was Pages-only and did not need an npm bump by itself.

## 0.27.0 - 2026-12-16

### Read before upgrading

- No scan-rule change. `vigilsutra --version` prints 0.27.0.
- A local `vigilsutra audit` still does not open a connection. The benchmark runner does use the network when it fetches a public repository. The scan after checkout does not.

### Changes

- The 18 study commits were scanned again on 2026-12-16 with history off. Finding counts are in `benchmarks/rescan-2026-12-16.json`. That file is not a recall number and not a false-positive rate.
- Large-repo times on the same Windows desktop, same commits: tokio 16.7 s (892 files, 184 findings), Kubernetes 219.3 s (31085 files, 23389 findings), VS Code 238.1 s (22041 files, 1639 findings). A truncated VS Code run from the same day was discarded.
- Line coverage on that scanner: 96.00% lines, 80.77% branches, 95.60% functions. 405 passed, 2 skipped, 0 failed. The 2026-12-08 figure stays in the history.
- Recall on NodeGoat, Juice Shop, and DVWA is not published. No independent human label file was added. Gold is not claimed. The Scorecard floor stays 7.2. shahvatsal.com was not updated.

## 0.26.0 - 2026-12-16

### Read before upgrading

- No scan-rule change. `vigilsutra --version` prints 0.26.0.
- The GitHub Action and the reusable workflow now download the signed hourly intel bundle before an audit. Set `intel: false` to keep the snapshot shipped in the package. A local `vigilsutra audit` still does not open a connection.

### Changes

- The intel job republishes when the last bundle is older than 1 hour, not 12. The files stay on the `intel-latest` release and the `intel-data` branch.
- CI imports that bundle, checks the hash and the signature, and fails the audit when the bundle is older than 36 hours. The match uses the lockfiles in the folder.

## 0.25.0 - 2026-12-15

### Read before upgrading

- No scan-rule change. `vigilsutra --version` prints 0.25.0.

### Changes

- OpenSSF Scorecard floor is locked at 7.2, the public result on 2026-12-14 for commit `c0f8326`. The weekly workflow uploads SARIF and fails if the overall score or any named check drops. An equal or higher score passes. A score of 8 or higher is not required. Gold is not claimed. See `docs/scorecard.md` and `examples/github-actions/scorecard-floor.yml`.
- shahvatsal.com was not updated.

## 0.24.0 - 2026-12-15

### Read before upgrading

- No scan-rule change. `vigilsutra --version` prints 0.24.0.

### Changes

- `benchmarks/pins.json` records the v0.1.0 study commits for NodeGoat, Juice Shop, and DVWA. `benchmarks/score.mjs` scores expected file:line rows and refuses a `labelledBy` that names an assistant or the maintainer. No independent human label file was added. No recall number is published for those three repositories.
- The weekly secret-benchmark workflow fails when VigilSutra recall or precision on the synthetic secret corpus drops below 0.95. The README badge points at that workflow. The badge is not a NodeGoat, Juice Shop, or DVWA score.

## 0.23.0 - 2026-12-14

### Read before upgrading

- No scan-rule change. `vigilsutra --version` prints 0.23.0.

### Changes

- The VS Code extension now speaks to `vigilsutra lsp`. Open and edited files get diagnostics. Hover and the Explain action use the same server. `test/editor-wire.test.mjs` drives that server and expects `VS-CODE-001`. A VS Code window was not opened. The owner accepted this test as the close for the editor task.
- The extension stays free of a dependency list and does not call `fetch`.

## 0.22.0 - 2026-12-14

### Read before upgrading

- `evidence --framework` accepts `owasp` and `cis` as well as `soc2`, `iso27001`, and `pci`. Each bundle still says it is not a certification.
- No scan-rule change. `vigilsutra --version` prints 0.22.0.

### Changes

- The language server offers an Explain code action for a finding on the current line.
- `editors/vscode` is an editor extension with no dependency list and no network call. A fresh VS Code window was not opened in this release.
- `packaging/` holds Homebrew, winget, and Scoop files for 0.22.0. They are not submitted to those stores. There is no single-file binary. The Docker image stays local and non-root.
- `assets/brand/` includes the Drive social preview and the 256 and 1024 mark images. The SVG logos were already the Drive files. See `docs/brand.md`.
- Gold is not claimed. Scorecard 6.8 on 2026-12-08 was not remeasured.

## 0.21.0 - 2026-12-14

### Read before upgrading

- No scan behavior change. `vigilsutra --version` prints 0.21.0.

### Changes

- The OpenSSF Best Practices status is written in `docs/assurance/openssf-best-practices.md`. The form is project 17570. On 2026-12-14 it was in progress: passing 93%, silver 0%. Neither badge is awarded. Gold is not claimed.
- Silver stays unmet. Continuity is unmet in `GOVERNANCE.md`. The six-month regression-test ratio was not counted. Line coverage was not remeasured after the 2026-12-08 run (96.01% lines, 80.98% branches, version 0.18.0).
- `SECURITY.md` says a reporter who wants credit is named, and one who does not is left unnamed.
- `CONTRIBUTING.md` asks for a `Signed-off-by` line (Developer Certificate of Origin).
- Docs that still said Scorecard 6.6, or that there was no Best Practices badge, now point at the form and at the 6.8 score written on 2026-12-08. That score was not remeasured.

## 0.20.0 - 2026-12-14

### Read before upgrading

- CycloneDX serial numbers are a hash of the package list. The same packages always get the same serial.
- A withdrawn advisory is kept and shown at info severity and low confidence. It is not treated as active malware.
- `supply.minReleaseAgeHours` in `.vigilsutra.yml` flags a release whose time in the local file `.vigilsutra/publish-times.json` is younger than that. Nothing is downloaded.
- Nine new rules (version 1.21.0): `VS-IAC-014` to `VS-IAC-018`, `VS-SECRET-028`, `VS-SECRET-029`, `VS-SUPPLY-007`, `VS-SUPPLY-008`. `--fail-on medium` can newly fail.
- `watch-org` and `--notify-url` use the network. `audit` and `intel sync` do not. `intel sync` reads zip files you already have. `--notify-url` sends finding counts only.
- An image's distribution packages are compared when the advisory data has rows for apk, deb, or rpm.

### Changes

- `sbom` and `stack --format cyclonedx` use a content hash for `serialNumber` on every run.
- The advisory builder keeps a withdrawn OSV document and sets `withdrawn`. `audit` shows it at info / low confidence.
- `audit --installed` flags a package `index.js` that is at least 4 MB, or one long line of symbols (`VS-SUPPLY-007`).
- Minimum release age reads a local publish-times file (`VS-SUPPLY-008`).
- New cloud rules: public snapshot, MFA delete off, default compute service account, a Cloudflare rule that allows every address, and a BigQuery or Snowflake grant to every account.
- `VS-SECRET-028` matches a Supabase `sb_secret_` key. `VS-SECRET-029` matches a Cloudflare API token assignment.
- Database fixtures now cover MariaDB, Valkey, OpenSearch, SQLite, Snowflake, and BigQuery.
- `image` reads an Ubuntu dpkg status and a text RPM list at `var/lib/rpm/manifest`. An RPM sqlite database is still not opened. Distribution packages are passed to advisory matching.
- `ingest` accepts `helm`, `scoutsuite`, and `steampipe`. Duplicate imported rows are dropped. `--with-audit` keeps audit findings and drops an ingest row with the same rule, path, line, and excerpt.
- `brief` prints a bulletin only when its service is in the stack inventory. The bulletin file is `.vigilsutra/bulletins.json`.
- `watch` repeats `brief`. `--every` is minutes. Without `--max-runs`, it runs once and points at the CronJob and systemd timer.
- `pwned` hashes stdin with SHA-256 and looks for that hash in a local range file. The value is not printed. It does not download a breach list.
- `intel sync <directory> --out <file>` builds a snapshot from OSV zip files already on disk. Extra words keep those ecosystems only. The download stays in the GitHub intel workflow.
- `watch-org <org>` lists public repository names when `GITHUB_TOKEN` or `GH_TOKEN` is set. With no token, nothing is contacted.
- Text reports add a one-line why and one suppress line.
- The NodeGoat check in the tests is a lockfile of the same shape, using lodash 4.17.15, which the shipped snapshot already matches. It is not a clone of the NodeGoat repository and it is not a recall number.
- Gold is not claimed. Scorecard was 6.8 on 2026-12-08 and was not remeasured. Git tags are not signed. The npm publish path still uses the Sigstore build attestation.

## 0.19.0 - 2026-12-14

### Read before upgrading

- A git hook under `.git/hooks` that contains a command is now `VS-AGENT-005`. Sample hooks and the rest of `.git` stay unread. Exit codes are unchanged.
- `exposure` JSON can include `assumeCompromised` when the git remote is on github.com, gitlab.com, or bitbucket.org. The secret value is still never printed.
- `stack` can list a Gradle Java version and an `apache/kafka` image that 0.18.0 left out. Intel `latest.json` gains `ecosystemBytes`.
- New command `verify-install`. The assistant server has one new read-only tool, `check_component`.
- The long README text moved to `docs/reference.md`. Links to old README headings need updating.

### Changes

- Git hooks under `.git/hooks` are scanned (sample hooks are not). Other `.git` data stays unread. A hook with a command is `VS-AGENT-005`.
- `stack` reads a Gradle `sourceCompatibility` or `JavaLanguageVersion`, and names `apache/kafka` images as Apache Kafka.
- `intel` bundle `latest.json` now records the byte size of each ecosystem advisory shard (`ecosystemBytes`).
- `exposure` sets `assumeCompromised` when the git remote is on github.com, gitlab.com, or bitbucket.org, and says to treat that as critical. The secret value is still never printed or sent.
- Brief schedule examples now include a Kubernetes CronJob and a systemd timer. VigilSutra still does not send Slack, email, or webhook messages.
- New command `verify-install <file>`: checks a downloaded release file against the `SHA256SUMS` of the same release, offline, and names the attestation command for the rest. Release checklist in docs/releasing.md. CI packs the source twice and requires identical files.
- A sample SOC 2 evidence bundle (`examples/sample-evidence/soc2`) made from the demo project, with checksums. Supporting evidence, not a certification.
- Docs site: a fixed install bar with a copy button on screens up to 640 px wide.
- Viewport screenshot tests talk to Chrome over a tiny built-in `ws://` client, so Node 20 needs no `--experimental-websocket`.
- Docs home Lighthouse mobile (lighthouse 12.6.0, local `site/dist`, 2026-12-09): performance 96, accessibility 100, best practices 100, SEO 100. Nav label is "Start in 5 minutes". Screenshot tests cover 360, 768 and 1280. Method: [docs/assurance/lighthouse-mobile.md](docs/assurance/lighthouse-mobile.md).
- README rewritten as a 60-second page (198 lines): what it is, one install command, real output, feature map, how it works, trust, CI, limits, FAQ. The long reference moved to [docs/reference.md](docs/reference.md); nothing was dropped. A test keeps the README short, its images described and its links valid. The FAQ in the README is now one line per question.
- Worktree scans of shallow clones, with no early stop: tokio `feddb7f` 36.9 s (892 files), Kubernetes `19e0a66` 290.0 s (31085 files), VS Code `2db3061` 346.2 s (22037 files). A same-host run more than 20% slower fails `benchmarks/perf/gate.mjs`. Table: [docs/benchmark-perf.md](docs/benchmark-perf.md).
- New perf baseline `benchmarks/perf/baseline-github-windows.json` from two real GitHub Actions runs. The weekly perf job gates against it, so an Actions regression above 20% can now fail.
- New docs page `Benchmark results`: the secret scores and the large-repository scan times, kept in step with `results.json` and `baseline.json` by `test/benchmark-page.test.mjs`, which also checks the example workflow and the two scheduled benchmark workflows.
- The secret benchmark now also runs Kingfisher. The 2026-12-09 run scored Gitleaks 8.30.1, TruffleHog 3.100.1 (50.0 % recall), detect-secrets 1.5.0 (0.0 %) and Kingfisher 2.22.0 (66.7 %) on the synthetic corpus, from a GitHub Actions run on Linux. An earlier local Windows run that listed TruffleHog at 0 % was a bad run and was replaced. A zero means that tool reported no file. The table is [docs/benchmark-secrets.md](docs/benchmark-secrets.md). shahvatsal.com was not updated.
- The assistant server has a read-only `check_component` tool. It takes one CPE 2.3 string and answers from end-of-life data. A CPE is not treated as a package name.
- The docs site header and the landing hero use the light and dark horizontal logos.
- `vatsalshah12` has write access. Invite 349632669 is accepted. That is not a second organization, an npm trusted publisher, or a second copy of the signing key. Continuity stays unmet.
- Governance no longer treats `vatsalshah-ai` as the maintainer's own login. A shared name is not an identity. Continuity still has no documented second signing key.
- Governance, the maintainer role, and the assurance case are written down. The OpenSSF Best Practices badge is linked from the README. The roadmap names 0.19.0 as the current release. Gold is not claimed. Scorecard was 6.8 on 2026-12-08 and was not remeasured for this release.
- The reusable workflow token can update the pull-request comment and the weekly issue. This repository calls that workflow on pull requests. Git history is left to the test workflow.
- Short FAQ, glossary, role notes, a first-15-minute page, and troubleshooting are generated from `docs/gen-plain.mjs`. The same FAQ is in the README. Each answer is under 80 words. The docs site was not copied to shahvatsal.com.
- Source files now carry a copyright line and `SPDX-License-Identifier: Apache-2.0`. A test fails if a new `.ts`, `.mjs`, or `.js` source file omits them.

## 0.18.0 - 2026-12-06

### Read before upgrading

- Secret rules no longer report a token whose body is one repeated character (`ghp_xxxx…`, `sk_live_xxxx…`, `AIzaXXXX…`), a `sha512-…` package integrity value, or a `pk_live_`/`pk_test_` publishable key assigned to a name such as `token`. These were false alarms; real tokens are unaffected. If you baselined any of them, the entries are now unused: run `vigilsutra baseline --prune`.
- The GitHub Action has a new input `comment` (default `"true"`). On pull requests, if the job has `pull-requests: write`, it keeps one comment up to date. Set `comment: "false"` to keep the old behaviour. Without the permission, and on fork pull requests, the text goes to the job summary instead.

### Changes

- New command `import`: carry over a Gitleaks `.toml`, a detect-secrets baseline or a TruffleHog config as a new policy file and a new `--rules` file, and list in plain words what could not be mapped. Guide: [docs/migrating.md](docs/migrating.md).
- New reusable workflow `.github/workflows/reusable-vigilsutra.yml` (typed inputs, outputs, least-privilege permissions, pinned actions), and a weekly template that keeps one tracking issue up to date. Examples in `examples/github-actions`.
- New open detection benchmark `benchmarks/secrets` (made-up credentials and look-alikes, precision, recall, run time; also runs Gitleaks, TruffleHog and detect-secrets when installed). Results: [docs/benchmark-secrets.md](docs/benchmark-secrets.md). The first run found the false alarms listed above, which are fixed.
- Releases also attach the signed build attestation as a `.sigstore.json` file.
- New workflows: `quality` (actionlint, dependency advisories and signatures, generated docs, site links, publish check, offline proof) and `dependency-review`. OpenSSF Scorecard runs weekly.
- Repository settings: `main` also requires resolved conversations, and GitHub refuses any third-party action that is not pinned to a commit.
- Brand kit (logo, favicon, social card) in `assets/brand`, used by the README and the documentation site.
- The example Dockerfile and the Semgrep comparison are pinned by digest.
- Documentation: test count, coverage, CodeQL, Scorecard and supply-chain figures remeasured on 2026-12-06.

## 0.17.0 - 2026-12-06

### Read before upgrading

- Folders named `vigilsutra-evidence/` are now ignored by every scan.
- Rules version is `1.20.0`: three new beta rules, 115 in all (`VS-EXT-001` appears only from `ingest`). With an intel bundle that has end-of-life data, `audit` now reports `VS-EOL-001` (medium) and `VS-EOL-002` (low), so `--fail-on medium` or `low` can newly fail.
- Each advisory in a JSON report can now carry `aliases` (CVE ids), when the data has them.
- Findings on the known-exploited list or reported as malicious are now listed first, ahead of other findings of higher severity.

### Changes

- New command `evidence`: a dated bundle mapping findings to SOC 2, ISO 27001 or PCI DSS subjects, with waivers, overdue findings (`sla.<severity>` in the policy) and an optional Ed25519 signature; `evidence verify` shows edits. Supporting evidence, not certification.
- Releases attach the packaged tarball, a CycloneDX SBOM and `SHA256SUMS`, with a signed build attestation; the release job requires two packs to be identical.
- `vigilsutra-evidence/` folders are never scanned.
- New command `image`: check a `docker save` file offline for secrets in every layer, a root user, vulnerable npm and Python packages, and write an SBOM with the distribution packages (which are not matched against advisories).
- New command `lsp`: a Language Server with findings and rule explanations while you edit.
- New command `exposure`: ordered steps for one exposed credential, and a private disclosure note that never holds the value.
- New command `ingest`: judge a Terraform plan or Kubernetes JSON export with the shipped rules, or list SARIF and Prowler results.
- New command `brief`: only what is new or worse since the last run, with a local history; `--inventory-from` checks a saved CycloneDX SBOM.
- New commands `ask` and `mcp`: local, read-only answers about packages, advisory ids, end of life and the last report.
- New command `vex` and `audit --vex`: OpenVEX and CycloneDX VEX "not affected" statements. Malicious packages are never hidden.
- New file `THIRD_PARTY_DATA.md`, and a guide: [after the scan](docs/response.md).
- Dependency findings show CISA's remediation due date, ransomware use and the exploit-score percentile. New gate `--fail-on-overdue-kev`.
- Reports name the sources of threat and lifecycle data (CISA KEV, EPSS by FIRST.org, endoflife.date).
- End-of-life findings in `audit`, new `--fail-on-eol` on `audit`, policy keys `eol.warnDays` and `eol.fail`.
- Eclipse Temurin, Amazon Corretto, SapMachine and Azul Zulu images, and Java in `.tool-versions`, are judged for end of life.
- Git metadata and the index are read through one opened file, so a file swapped between the size check and the read is refused.
- Documentation site build: quotes are escaped in diagram labels, search result links are encoded, and the deploy is tried a second time when GitHub has not listed the uploaded site yet.
- The self-audit workflow holds `security-events: write` on its one job only.
- The `intel` workflow is scheduled four times an hour, because GitHub delayed or dropped most hourly runs, and writes the build time into the release notes.

## 0.16.0 - 2026-12-04

### Read before upgrading

- Rules version is `1.18.0`: three new beta rules, 112 in all. `VS-SUPPLY-005` is `high`, so `--fail-on high` can newly fail on a matching install script; `--stable-only` leaves beta rules out of the gate.
- `node_modules` is read only with `--installed`. The new rules were tried on test cases only, so their false-positive rate on real projects is unknown.

### Changes

- New rule `VS-AGENT-005`: a VS Code task that runs on folder open, or a Claude Code session-start hook that downloads, decodes or runs a script from the editor folders.
- New rule `VS-SUPPLY-005`: an install script that bootstraps a worm-style loader, decodes base64 or names a credential file.
- New `audit --installed`: the same install-script checks on packages under `node_modules`, and rule `VS-SUPPLY-006` for file names a campaign lists (`files` in `campaigns/campaigns.json`).
- Rules version `1.18.0`, 112 rules; the three new ones are beta.

## 0.15.0 - 2026-12-04

### Read before upgrading

- No rule was added or removed: rules version stays `1.17.0`, 109 rules.
- New commands `stack`, `eol` and `intel campaigns`, and gates `--fail-on-kev`, `--min-epss`, `--fail-on-eol`. Nothing is downloaded; the scanner stays offline.
- Packages reported as malicious (OpenSSF `MAL-` records) are now `critical`. Earlier releases rated them `medium`, so `--fail-on high` passed a known malicious package. They also fail with `--ignore-dev`. Expect new gate failures if a lockfile holds one.

### Changes

- Dependency findings show `dependency.malicious`; the advice is to remove the package and treat secrets on machines that installed it as exposed.
- Attack-campaign list: `campaigns/campaigns.json` is carried in the intel bundle, matched like an advisory and listed by `vigilsutra intel campaigns`. It ships empty.
- New `vigilsutra stack`: an inventory of runtimes, container images, database engines, Terraform providers, Helm dependencies, GitHub Actions, frameworks and packages, with purl and, for known products, CPE. See `docs/stack.md`.
- New `vigilsutra eol`: end-of-life and support-ending report from the endoflife.date data in an intel bundle, with `--fail-on-eol`, `--warn-days` and `--ics`. The intel job now includes `eol.json.gz`.
- Known-exploited (CISA KEV) and exploit-probability (FIRST EPSS) data from an intel bundle: dependency findings show `exploited` and `epss`, and `--fail-on-kev` and `--min-epss` gate on them. Both exit 3 when no such data is in use, so a gate never passes by accident.
- The `intel` workflow builds a signed bundle every hour from OSV, CISA KEV, FIRST EPSS and endoflife.date and publishes it as the `intel-latest` release asset and the `intel-data` branch. The scanner never downloads it. See `docs/intel-pipeline.md`.
- `scripts/build-advisories.mjs` records CVE aliases and takes `--out`. The release workflow ignores the `intel-latest` release.
- Rolling `intel-latest` bundles built before 2026-12-04 lack the CVE aliases, so `--fail-on-kev` and `--min-epss` miss advisories listed under other ids. Download a newer bundle.

## 0.14.0 - 2026-12-02

### Read before upgrading

- No rule changed: rules version stays `1.17.0`, 109 rules, so existing gates give the same findings.
- New commands and options (`intel`, `diff`, `triage`, `--no-intel`, `--max-intel-age`, `--format pr-comment`). Nothing is downloaded; the scanner stays offline.
- JSON reports gain `intel` and `waived`; both are optional in `schemas/scan.schema.json`.
- `--max-intel-age` exits 3 when advisory data is older than the limit; it is off unless you pass it.

### Changes

- The package now ships the maintainer public key for intel bundles (`3c4618b64d3a53ae`, valid until 2028-12-31), so bundles signed by the maintainer verify without `intel trust`.
- New `intel` command (`status`, `import`, `verify`, `export`, `trust`) for signed offline intel bundles, with `audit --no-intel` and `--max-intel-age`. JSON reports record the data source in `intel`. Design: `docs/decisions/0001-intel-bundles.md`; guide: `docs/air-gap.md`; builder: `scripts/build-intel.mjs`. Nothing is downloaded.
- New `diff <base.json> <head.json>`: new, fixed and unchanged findings; `--fail-on` judges only new ones.
- New `triage`: accept, waive or mark findings one by one, writing the baseline and policy waivers.
- New format `pr-comment` for a pull or merge request, without evidence. Reports list waived findings with owner, end date and reason.
- Docs: README status and the CI example say 0.14.0. The advisory snapshot date in the README and the security model is 2026-11-29, matching `advisories/db.json.gz`. The 18-repository study is still not re-run. Coverage figures in the README are still the 2026-11-07 measurement.

## 0.13.0 - 2026-12-01

### Read before upgrading

- **Security fix, upgrade soon.** Versions 0.12.0 and earlier wrote reports and other output through a symlink or junction inside the scanned project, so a hostile repository could overwrite files elsewhere on the machine.
- A command now fails, without writing, when its output path inside the project goes through a link. Projects that link `vigilsutra-report` on purpose must use `--report-dir` outside the project.
- Large HTML reports show details for the 50 most severe findings; `results.json` holds all of them.
- One new rule, `VS-IAC-013`.

### Changes

- Project documents: a generated page of what is not detected, supported versions and disclosure, CODEOWNERS, issue templates for false positives and misses, and a first pull request guide.
- New rule `VS-IAC-013`: Cloudflare zones with TLS off, flexible, or below 1.2. Rules version `1.17.0`, 109 rules.
- `--stable-only` keeps beta rules from failing `--fail-on`; they are still reported.
- HTML report: severity ring, files with the most findings, category filter, grouping by file, rule or category, copy locations, and a `report.theme` policy key. Large reports show the most severe findings and point to `results.json`.
- Security: reports, `--out`, `baseline --out`, `fix --apply` and `adapters install` refuse to write through a symlink or junction inside the project, which a hostile repository could use to overwrite files elsewhere.
- The rule fuzz tests also run nightly with a new seed.
- `publish-check --archive <file>` checks a built wheel, sdist, npm tarball, zip or tar, unpacked in memory.
- This package now runs `publish-check` on itself before publishing.

## 0.12.0 - 2026-11-30

### Read before upgrading

- Advisory findings are now one per package version, so counts drop. Tools that expect one result per advisory must read the `dependency` object in JSON.
- Advisory findings are `potential`, and development-only packages rank one severity lower, so a `--fail-on` gate can pass where it failed before.
- Baselines from 0.11.0 keep covering the packages they accepted. A newly published advisory reopens its package.
- `rules list` prints a maturity column.

### Changes

- Rules version `1.16.0`, 108 rules.
- HTML report: a verdict, a "Fix first" list with one action per rule, Auto, Light, Dark and Mix themes (`--theme`, `?theme=`), print layout and clearer focus rings.
- Hardening: git objects are never inflated past 32 MiB and delta chains are limited, so a hostile repository cannot exhaust memory. Reports say that quoted project text is data, not instructions.
- Rules state a maturity (`stable` or `beta`) and CWE links. `rules list --maturity`, and `explain <fingerprint>` explains one finding from a report. Maturity does not change what fails a gate.
- New `publish-check [path] --target npm|docker`: fails when the files to be published hold secrets, environment or credential files, keys, dumps or source maps.
- `doctor --prove-offline [path]` audits with network, DNS and process calls blocked and reports any attempt. `doctor` shows the install path and advisory snapshot age. New `PRIVACY.md`.
- Advisory findings are grouped: one per package version, with every advisory id, the lowest version that fixes all of them, direct or development use, and the path that brought the package in (npm lockfile 2 and 3). JSON has a `dependency` object; reports list dependencies separately.
- Advisory findings are `potential`, since reachability is not checked, and development-only packages rank one severity lower. `--ignore-dev` keeps them from failing `--fail-on`.
- A baseline that accepted every old per-advisory finding of a package still covers it.

## 0.11.0 - 2026-11-30

### Read before upgrading

- Expect new findings: 28 new rules, and known vulnerabilities are now matched for Cargo, Composer, RubyGems, Maven and NuGet. A `--fail-on` gate may start failing.
- A Dockerfile without `HEALTHCHECK` gets an info finding. `HEALTHCHECK NONE` answers it.
- Baselines written by 0.9.0 or earlier may show findings of the revised rules again. Write the baseline again after reviewing them.
- The Docker image writes reports to `/out`. Use the `docker run` command in the README.

### Changes

- Rules version `1.15.0`, 108 rules.
- The GitHub Action uploads with `codeql-action` 4.39.5.
- New secret rules `VS-SECRET-015` to `VS-SECRET-027`: OpenAI, Anthropic, Hugging Face, SendGrid, Slack and Discord webhooks, AWS secret access key, Twilio, Mailgun, DigitalOcean, PyPI, Shopify, Stripe webhook secret, Telegram. Secrets in Docker `ARG` lines are found.
- New Docker rules `VS-DOCKER-004` to `VS-DOCKER-007`. `VS-DOCKER-001` judges the last `USER` of the final stage. `Containerfile` is read.
- The Docker image is built in two stages from a pinned base, holds everything `init` and `adapters` need, and writes reports to `/out`.
- New database rules `VS-DB-003` to `VS-DB-007` (listening everywhere, TLS off, default passwords, open data rules, grants to everyone) with a matrix in `docs/databases.md`.
- New cloud rules `VS-IAC-007` to `VS-IAC-012` (encryption, logging and protection off, metadata v1, long-lived keys, public cluster API, wildcard origins).
- `VS-DB-002`, `VS-IAC-002`, `VS-IAC-004` and `VS-IAC-006` cover more engines, Ansible, Pulumi, CDK and ARM templates.
- The bundled advisory snapshot (2026-11-29) now also covers Cargo, Composer, RubyGems, Maven and NuGet, so scans of those projects report new findings.
- Withdrawn advisories are left out of the snapshot.
- Worded versions such as `1.0.0.rc1` and `4.1.0.Final` compare correctly.
- The SBOM is validated against the CycloneDX 1.6 JSON schema in tests.

## 0.10.0 - 2026-11-29

### Read before upgrading

- Exit codes changed: an incomplete scan with `--fail-on` exits 3 (was 2), and internal errors exit 4. Update scripts that test for exact codes.
- A custom rules file with a nested repetition such as `(a+)+` is now refused.
- SARIF reports history findings at the real file path, so code scanning may close the old alerts and open new ones.

### Changes

- Baselines written by 0.9.0 or earlier keep following moved files.
- `gradle.lockfile` and NuGet `packages.lock.json` are read for the SBOM and advisory matching.
- The SBOM states component scope where a manifest does, and a dependency graph from npm lockfile versions 2 and 3.
- Custom rules can be written in YAML, kept as a folder (rule pack), and use `exclude`, `message` and `examples`. Nested repetition is refused, slow patterns fail `rules test`, and a rule over its time budget makes the scan incomplete. SARIF describes custom rules.
- `pom.xml` direct dependencies are read for the SBOM and advisory matching.
- Reports state the advisory snapshot date and flag it as stale after 30 days. `advisories status` and `advisories verify` support updating it offline.
- Exit codes: an incomplete scan with `--fail-on` now exits 3 (was 2), and internal errors exit 4.
- Bare `vigilsutra` in a terminal scans the current folder. `help <command>` shows examples; `--quiet`, `--verbose`, `--debug`, `FORCE_COLOR`, a next-step line, fish completion and a man page.
- `--format gitlab` and `--format codeclimate`. SARIF carries the evidence snippet; `--include-suppressed` adds accepted findings as suppressed results.
- The Action can upload SARIF (`upload: "true"`) and stops early on Node below 20.
- HTML report: text search, hide test paths, group by file, copy fingerprint and a baseline snippet. One inline script, allowed only by its hash; nothing is loaded from the network.
- Git history findings group the same secret across versions, say when it was first seen and whether it is still current, and give rotation steps. `--authors` adds author name and commit subject.
- SARIF reports history findings at the real file path, names the commit, and states the place in each message.
- Baselines survive rule revisions. `baseline --prune` removes entries that no longer match.
- Optional inline `vigilsutra-ignore` comments with expiry and reason (`allowInlineIgnores: true`). `vigilsutra waivers` lists waivers; reports warn about missing reasons and near expiry.
- `.angular` caches are ignored.

## 0.9.0 - 2026-11-29

### Read before upgrading

- New rules add findings, including low-severity ones on typical Kubernetes manifests, so a `--fail-on low` gate is likely to fail.

### Changes

- New rules: `VS-SECRET-013` (password inside a URL), `VS-SECRET-014` (netrc password), `VS-K8S-008` to `VS-K8S-013` (image tags, writable filesystem, token mount, plain secret values, open load balancer, cluster-admin) and `VS-IAC-006` (public CloudFormation or Bicep resources). Rules version `1.13.0`, 80 rules.
- `VS-K8S-007` judges each document of a multi-document file.
- `VS-SECRET-004` no longer reports template or path text assigned to a bare `token` name.
- `VS-CODE-012` reports `res.cookie` calls that leave out `httpOnly` or `secure`.

## 0.8.0 - 2026-11-28

### Read before upgrading

- 12 new rules can add findings and fail a gate that passed with 0.7.0.
- `VS-CICD-008` reports any pull request workflow on a self-hosted runner.
- SBOM purls change for PyPI names that contain `_` or `.`.

### Rules (59 to 71, rules version `1.12.0`)

- Workflows: `VS-CICD-006` to `VS-CICD-010` (`secrets: inherit`, event data in `GITHUB_ENV`, self-hosted runners, artifact downloads and kept checkout credentials in privileged workflows). `VS-CICD-002` reports checkout of the pull request's source repository; `VS-CICD-004` covers more attacker-controlled fields.
- Code, matched on one line: `VS-CODE-014` to `VS-CODE-020` (predictable random secrets, unverified JWTs, debug settings, deserialization, XML external entities, shell commands from variables, prototype pollution). `VS-CODE-008` reads Mongo `$function`; `VS-CODE-012` reports a disabled `sameSite`.

### Features

- `--local` also reads untracked `.env` files and marks findings that are local only or uncommitted. They still count for `--fail-on`.
- `--format csv` and `--format junit`.
- The GitHub Action sets `total`, `critical` and `high` outputs.
- Text, Markdown and HTML reports show each finding's note, such as the commit date of a history finding.
- `VS-AGENT-004` shows the text that hidden tag characters spell.
- `Pipfile.lock` and `uv.lock` are read, and reports list dependency files that were found but not read.
- Reports say when a clone is shallow and that only commits reachable from HEAD are read.
- SBOM components carry `bom-ref`, PyPI purls use normalised names, and the project name and version come from the root `package.json`.

## 0.7.0 - 2026-11-28

### Read before upgrading

- Each secret on a line is now its own finding. Minified and vendored files can report many more, so a gate that passed can fail.
- `fix` no longer rewrites MD5 calls.
- Files such as `.env-stag` are now treated as environment files, and `.env-example` as a template.

### Changes

- Each distinct secret on a line is reported as its own finding.
- `VS-SECRET-004` reads `encryption_key`, `signing_key`, `bearer` and `.pypirc`. Environment templates named with `-` or `_` (such as `.env-example`) are treated like `.env.example`.
- `fix` no longer rewrites MD5; the README lists what `fix` changes.
- Piping output into a command that closes early no longer prints a stack trace.
- Reports name the advisory database file without its full path.
- New stability page for the report format, fingerprints and exit codes.

## 0.6.1 - 2026-11-28

- `VS-SECRET-004` reports passwords such as `Password123!`, which the placeholder filter skipped.
- Fewer false positives in `VS-SECRET-004`: instructions such as `replace-with-...` in example files, `UPPER_SNAKE_CASE` constant names, and status words under a bare `pass` key are no longer reported.

## 0.6.0 - 2026-11-28

### Read before upgrading

- `VS-CICD-005` and `VS-K8S-007` are low severity and common, so a `--fail-on low` gate is likely to fail.
- New language patterns can fail a higher gate that passed with 0.5.0.
- Recreate a baseline to let it follow moved files.

### Fixes

- Waivers for Kubernetes rules (`VS-K8S-*`) stopped the scan with an error, and the published finding schema rejected those rule ids.

### Rules (56 to 59, rules version `1.9.0`)

- `VS-CODE-013`: request data into a shell or SQL call (Go, Java, Kotlin, PHP, Ruby, C#).
- `VS-CICD-005`: workflow without `permissions`. `VS-K8S-007`: no resource limits.
- `VS-CODE-005`, `006` and `009` to `011` also read Go, Java, Kotlin, PHP, Ruby and C#. These language checks match one line.
- `VS-CICD-002` covers `workflow_run`. `VS-CICD-001` and `004` read composite actions.

### Features

- Baselines follow a moved file; a copy is still reported.
- The SBOM carries package hashes and licences from npm lockfiles.
- A warning when the report folder is listed in `package.json` `files`.

## 0.5.0 - 2026-11-28

### Read before upgrading

- Scans report more than 0.4.2 did (14 new rules, wider secret coverage), so a `--fail-on` gate that passed can fail.
- With `--fail-on`, an incomplete scan (time or file limit, including Git history) exits 2 instead of passing.
- Unknown command-line options are now errors.
- The GitHub Action reads `.vigilsutra.yml` from the base commit on pull request and merge queue runs, and shows annotations.
- Some baseline fingerprints change for lines with repeated secrets; refresh a baseline if needed.

### Security and fixes

- Every secret on a line is redacted, including a second value matched by the same rule and values in different windows of a long line.
- A placeholder earlier on a line no longer hides a later secret, and only values made entirely of filler words count as placeholders.
- `--report-dir` on a folder with other files, such as the project root, no longer overwrites its `.gitignore`.
- A mistyped `--fail-on` can no longer pass a CI gate; `--flag=value` works.
- A pull request can no longer ignore its own findings by editing the policy file.
- `--staged` applies policy ignore patterns and the file size limit.
- `fix --apply` no longer rewrites SHA-1, which protocols such as the WebSocket handshake require.
- UTF-16 files with a byte-order mark are scanned. A byte-order mark no longer breaks `.vigilsutra.yml`.
- Scoped npm packages get a valid purl in the SBOM.
- `VS-IAC-001` reports open ingress that follows an egress block and Azure `*`/`Internet` sources. `VS-IAC-003` reports `*` anywhere in an action list.

### Rules (42 to 56, rules version `1.6.0`)

- Hidden Unicode: `VS-AGENT-004`.
- Web requests on the same line (JavaScript, TypeScript, Python): `VS-CODE-008` to `VS-CODE-012`.
- Kubernetes and Compose: `VS-K8S-004` to `VS-K8S-006`, `VS-COMPOSE-001`.
- Databases and cloud: `VS-DB-001`, `VS-DB-002`, `VS-IAC-004`, `VS-IAC-005`.
- Workflows: `VS-CICD-002` reports checkout of `refs/pull/.../merge`; `VS-CICD-004` also reads `actions/github-script`.

### Coverage

- Secret rules read `dist/`, `build/`, `out/`, `vendor/` and `*.min.js`. Other rules skip them.
- `VS-SECRET-004` reads unquoted values in configuration files, real-looking values in `.env` example files, and the names `token` and `cryptoKey`.
- Lockfiles are read at any depth, including npm lockfile version 1 and Yarn Berry.
- The SBOM reads `Cargo.lock`, `poetry.lock`, `composer.lock` and `Gemfile.lock`. Advisory matching covers Poetry (PyPI), not the other three ecosystems.
- More generated cache folders are ignored.

### Features

- Custom rules from a JSON file with `--rules`, and `vigilsutra rules test <file>`.
- `--annotate` prints GitHub Actions annotations. The Action also writes the report to the job summary.
- SARIF adds `security-severity`, `helpUri` and `automationDetails`.
- `SOURCE_DATE_EPOCH` gives byte-identical reports and SBOM.
- Waivers accept a wildcard path, an optional `:line` and an optional reason.
- Findings from Git history state the commit date and whether the file still exists in HEAD.
- Long-line evidence shows the match. The HTML report has readable badge colours and severity filters.
- Report files are owner-only on POSIX, with a warning for commonly published folders.
- Shell completion for bash, zsh and PowerShell, and suggestions for mistyped commands.

## 0.4.2 - 2026-11-24

- New documentation site (`site/`): guided pages, diagrams, charts, six real-world scenarios, light theme by default with a dark option, phone and desktop layouts, search, and a fresh sample report generated from the real CLI. Built by a zero-dependency generator and deployed by the Pages workflow. No rule or CLI changes.

## 0.4.1 - 2026-11-16

- Report footers (HTML and Markdown) show the author credit as plain text instead of a link to shahvatsal.com, so the HTML report contains no remote links and stays fully offline.
- The author credit links to shahvatsal.com in the README, `llms.txt`, `CITATION.cff` and `package.json`.
- No rule or CLI behaviour changes.

## 0.4.0 - 2026-11-07

- Git history reads SHA-1 and SHA-256 objects (loose and pack index version 2, including deltas) until the time limit. The 200-commit and 2,500-blob caps are gone. A blob over 1 MiB is still skipped. `--no-history` skips the pass.
- `VS-SUPPLY-004` matches resolved npm, PyPI, and Go versions against `advisories/db.json.gz`, an OSV snapshot built 2026-11-07 (npm, PyPI, Go). No network call. `--no-advisories` skips it. `--advisories <file>` selects another snapshot.
- `vigilsutra sbom` writes a CycloneDX 1.6 JSON bill from `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, pinned `requirements.txt` lines, and `go.mod`. Ranges are not listed as if they were exact.
- `vigilsutra fix` prints deterministic edits and writes them only with `--apply`. It can flip privileged and host-namespace flags, a public storage ACL, disabled TLS checks, and MD5/SHA-1 hash calls. It does not delete secrets or invent a user name or a commit SHA.
- Request-like names (`req`, `request`, `params`, `query`, `body`, `input`, `event`) are tracked through relative JavaScript, TypeScript, and Python imports. `VS-CODE-001` raises confidence when that name reaches `eval` or `exec`. Object fields, dynamic `import()`, and function return values are not tracked.
- Rules version is `1.2.0`.

## 0.3.0 - 2026-11-07

- Git history is read from `.git` objects (loose and SHA-1 packs, including deltas) without running `git`. Removed secrets can still be reported under `git-history/<commit>/<path>`. Caps: 200 commits, 2,500 blobs. `--no-history` skips it. Identical worktree copies are not reported twice.
- `--since <rev>` scans only worktree files that differ from that revision. `--staged` scans the git index, which is what `vigilsutra init --hook` installs as a pre-commit hook.
- New secret rules: JWT (`VS-SECRET-007`), npm tokens (`008`), Stripe secret keys (`009`), Google API keys (`010`), Azure storage account keys (`011`), GitLab personal access tokens (`012`). Excerpts stay redacted.
- Manifest rules `VS-SUPPLY-001` through `003` flag unauthenticated dependency URLs, wildcard versions, and install scripts that download code. Advisories are still not matched.
- Waivers in `.vigilsutra.yml` use `ruleId|path|owner|YYYY-MM-DD`. A waiver past its date does not hide the finding. Active waivers are disclosed.
- `VS-CODE-001` raises confidence when the same file assigns a request-like name into `eval`. That is not interprocedural taint analysis.
- Lines longer than 2,000 characters are scanned in overlapping windows. When a filesystem reports inode 0, a swapped file is refused if size or mtime changed.
- File-copy adapters for Cursor, Codex, Gemini CLI, and Copilot, beside Claude. In-IDE invocation is not automated-tested. Twelve specialist skills shipped; skills that have no rule say "not assessed".
- `Dockerfile` (not published), composite `action.yml`, and a GitHub Pages workflow for `docs/`.
- Rules version is `1.1.0`. Docs that still said v0.1.0 were corrected.

## 0.2.3 - 2026-11-06

- `vigilsutra audit` and `vigilsutra report` always write `vigilsutra-report/report.md` and `report.html` (plus `results.json` and `results.sarif`), including when the command is piped or run in CI. The short summary stays on stdout. `--no-report` skips the files. The folder notice goes to stderr so JSON and SARIF on stdout stay valid.

## 0.2.2 - 2026-11-06

- Local `.env` files are no longer reviewed when git does not track them. `VS-SECRET-006` and the other rules see an environment file only if it is listed in the git index, or if the folder has no usable git index. `.env.example`, `.env.sample`, and `.env.template` are unchanged. The check reads the index file directly and does not run `git`. Path compare follows `core.ignorecase` (on by default for Windows and macOS).
- Required CI is Ubuntu and Windows on Node 20, 22, 24 and 26. Hosted `macos-latest` jobs stayed queued and were cancelled with zero steps, which failed the check before any test ran. The suite is plain Node and has no native addon.

## 0.2.1 - 2026-11-04

- Rewrote the six agent skills (`agents/*/SKILL.md`): descriptions that trigger on what users actually say, the reason behind each safety rule, the new `vigilsutra report` command, `--no-policy` for code you do not own, `pathContext` triage, and explicit "not for" and limits sections.

## 0.2.0 - 2026-11-04

- **Reports as files.** New `vigilsutra report` command, and `audit --report` / `--report-dir`, write `report.md`, `report.html`, `results.json` and `results.sarif` (plus a `.gitignore`) to `./vigilsutra-report/`. In an interactive terminal, `audit` without `--format` or `--out` now does this by default; piped or CI runs are unchanged. `--no-report` turns it off.
- **Clearer reports.** Markdown and HTML now open with a plain-language "what to do first" summary, severity counts, a how-to-read guide, a findings table, findings grouped by severity with Fix and Verify steps, next steps, and scope and limits. The HTML file is self-contained, supports light and dark mode and printing, and has no scripts or remote resources.
- The `vigilsutra-report/` folder is ignored by scans, so reports are never re-scanned.
- CI: macOS runs Node 22 and 26 only (macOS runners were queued for hours and showed as failed checks); Dependabot no longer proposes major `@types/node` bumps.

## 0.1.3 - 2026-11-04

- Build with TypeScript 7.0.2 (`tsconfig.json` now lists `"types": ["node"]`); GitHub Actions updated to current majors (checkout 7, setup-node 7, codeql-action 4, upload-artifact 7), still pinned to commit SHAs.

## 0.1.2 - 2026-11-01

- CI now tests Node 20, 22, 24 and 26 (current LTS) on Ubuntu, macOS and Windows; all 12 jobs pass. Docs updated. No code changes.

## 0.1.1 - 2026-11-01

- Release workflow publishing to npm with provenance (Trusted Publishing); Dependabot for Actions and npm; workflow actions pinned to commit SHAs; OpenSSF Scorecard workflow; manual benchmark workflow.
- **Security fixes from an internal review** (see docs/assurance/internal-review.md): adapter uninstall validates manifest entries; a project policy that narrows scope is disclosed in reports (`--policy`, `--no-policy` added); single-descriptor file reads with inode check; SARIF paths percent-encoded; Markdown and terminal output neutralize hostile file names and control characters; per-rule per-file finding cap.
- **Two quadratic regular expressions fixed** (found by new fuzz tests).
- **Fewer false positives**, found by running on 18 public repositories (quoted local workflows, string-literal matches, JWT `verify=False`, `usedforsecurity=False`, routes and egress rules, `Effect: Deny`, `$variable` placeholders, `.env` placeholders, nonroot images, sanitized HTML, translation files). Findings in test, example, archived and vendored paths now have low confidence and `pathContext: test-or-example`.
- `failOn` in `.vigilsutra.yml` is now applied.
- New: runtime offline test, fuzz/ReDoS tests, benchmark tooling (`benchmarks/`), assurance documentation (`docs/assurance/`), SBOMs, coverage report.

## 0.1.0 - 2026-10-31

First public release (early). Published to npm as `vigilsutra@0.1.0`.

- Offline, read-only CLI: `audit`, `baseline`, `verify`, `rules`, `explain`, `doctor`, `init`, `adapters`.
- 32 rules across secrets, GitHub Actions, Docker, Kubernetes, Terraform, JS/TS/Python code patterns, AI agents, privacy signals and process.
- Reports: text, JSON, Markdown, SARIF 2.1.0, escaped HTML.
- Secret redaction in all formats; stable fingerprints that exclude secret values and line numbers.
- Safe scoping: symlinks never followed, size/count/time limits, binary skipping.
- Six Agent Skills and a Claude Code project adapter (preview, no-overwrite, manifest-based uninstall).
- Not included yet: dependency/SBOM/advisories, other IDE adapters, local-LLM adapter, waivers, patch proposals.
