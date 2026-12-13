<!--meta nav="CLI reference" group="Reference" desc="Every command and flag, exit codes, the files the tool reads and writes, and the exact help text of the installed version."-->
# CLI reference

<p class="lead">Every command, with what it reads, what it writes, and when to use it. The help text at the bottom is generated from the real CLI on every site build, so it cannot drift.</p>

## Commands at a glance

| Command | What it does | Writes files? |
|---|---|---|
| `vigilsutra report [path]` | Scan and write `report.md`, `report.html`, `results.json`, `results.sarif` | Yes, the report folder |
| `vigilsutra audit [path]` | The same scan. Prints the summary and, in a terminal, also writes the report folder | Report folder unless `--no-report` |
| `vigilsutra fix [path]` | Preview deterministic safe edits | Only with `--apply` |
| `vigilsutra verify --previous <results.json>` | Re-scan and compare with an earlier run | No |
| `vigilsutra baseline --out <file>` | Record current findings as accepted | The baseline file |
| `vigilsutra sbom [path]` | CycloneDX 1.6 bill of materials | Only with `--out` |
| `vigilsutra stack [path]` | What the project runs on: runtimes, images, services, actions, frameworks and packages. `--format table`, `json` or `cyclonedx` | Only with `--out` |
| `vigilsutra eol [path]` | Which of those are past or near end of life, from an intel bundle | Only with `--ics` |
| `vigilsutra explain <RULE-ID>` | Explain one rule: why, fix, verification, false positives | No |
| `vigilsutra explain <fingerprint>` | Explain one finding from the last report, or `--previous <file>` |  |
| `vigilsutra rules list --maturity stable` | Only stable or beta rules (`--maturity`) |  |
| `vigilsutra rules list` | List all rules | No |
| `vigilsutra doctor` | Environment and offline-readiness check | No |
| `vigilsutra doctor --prove-offline [path]` | Audit with network and process calls blocked, and report any attempt |  |
| `vigilsutra init [path]` | Create `.vigilsutra.yml` (never overwrites); `--hook` adds a pre-commit hook | The policy file, the hook |
| `vigilsutra adapters ...` | Install or remove AI-assistant skills | Skill files |

## `audit` flags

| Flag | Meaning |
|---|---|
| `--format <f>` | `text` (default), `json`, `markdown`, `sarif`, `html`, `csv`, `junit`, `gitlab`, `codeclimate` |
| `--out <file>` | Write that format to a file instead of the screen |
| `--fail-on <sev>` | Exit 1 if any finding is at or above `critical`, `high`, `medium`, `low` or `info` |
| `--ignore-dev` | With `--fail-on`, do not fail on development-only dependencies |
| `--stable-only` | With `--fail-on`, do not fail on findings of beta rules |
| `--theme <name>` | HTML report theme: `auto`, `light`, `dark` or `mix` |
| `--baseline <file>` | Hide findings recorded in the baseline; the count is still shown |
| `--policy <file>` / `--no-policy` | Use a policy file you trust / ignore the project's own policy |
| `--report`, `--report-dir <dir>`, `--no-report` | Control the report folder |
| `--no-history` | Do not read git objects |
| `--since <rev>` | Scan only worktree files that differ from a git revision |
| `--staged` | Scan the git index (what the next commit records) |
| `--local` | Also read untracked `.env` files, and mark findings that are not in the last commit. They still count for `--fail-on` |
| `--installed` | Also check the packages under `node_modules`: their install scripts, and file names a campaign in the intel bundle lists. Nothing is run |
| `--no-advisories` / `--advisories <file>` | Skip or replace the advisory snapshot |
| `--fail-on-kev` | Exit 1 when a dependency has an advisory on the known-exploited list. Needs an intel bundle with `kev.json`; exits 3 without one |
| `--fail-on-overdue-kev` | Exit 1 when a known-exploited advisory is past CISA's remediation date. Exits 3 when the bundle has no dates |
| `--min-epss <0-1>` | Exit 1 when a dependency has an exploit-probability score at or above this. Needs `epss.json` in the bundle; exits 3 without one |
| `--fail-on-eol` | `audit` and `eol`: exit 1 when something is past end of life. Exits 3 without lifecycle data |
| `--warn-days <n>` | `eol`: report support ending within this many days (default 90) |
| `--ics <file>` | `eol`: write the end dates as a calendar file |
| `--no-intel` | Ignore an installed intel bundle and use the shipped snapshot |
| `--max-intel-age <n>` | Exit 3 when the advisory data is older than `n` hours, days or weeks (`72h`, `3d`, `2w`) |
| `--no-color` | Plain output; `NO_COLOR` also works |

## Flags of other commands

| Flag | Meaning |
|---|---|
| `--project <dir>` | `adapters install` and `uninstall`: the project to change |
| `--rules <file>` | Also apply custom rules from a JSON file |
| `--force` | `adapters install`: overwrite existing files |
| `--dry-run` | `adapters install`: show the plan only |
| `--annotate` | Also print GitHub Actions annotations |

## Newer flags and commands

| Flag or command | Meaning |
|---|---|
| `--include-suppressed` | Add baselined and waived findings to SARIF as suppressed results. Some viewers still show them |
| `--quiet` / `--verbose` | Summary line only / also scope notes and timing |
| `--debug` | Stack on failure; after a scan, diagnostics with no paths or code |
| `vigilsutra help <command>` | One command with examples |
| bare `vigilsutra` | In a terminal, scans the current folder and writes reports |
| `--authors` | Add commit author name and subject to Git history findings. Off by default, because reports are shared |
| `--prune` | `baseline`: drop entries that no longer match |
| `vigilsutra intel status`, `campaigns`, `import <bundle>`, `verify <bundle>`, `export <file>`, `trust <key.pem>` | Install and check a signed intel bundle on a machine with no network. `import --allow-older` replaces a newer bundle with an older one |
| `vigilsutra advisories status [file]` | Date, age and ecosystems of a snapshot |
| `vigilsutra advisories verify <file>` | Check a snapshot with `--sha256 <hex>`, or `--signature <file>` with `--public-key <file>`. Nothing is downloaded |
| `vigilsutra publish-check [path]` | Check what would be published (`--target npm` or `docker`, or a built package with `--archive <file>`) for secrets and files that should not ship |
| `vigilsutra diff <base.json> <head.json>` | New, fixed and unchanged findings of two JSON reports; `--fail-on` judges only new ones; `--format pr-comment` |
| `vigilsutra triage [path] --owner <name>` | Accept, waive or mark findings one by one; `--days` sets the usual waiver life |
| `--report-url <url>` | Link to the full report in a `pr-comment` |
| `vigilsutra waivers [path]` | List waivers with owner, reason and days left |
| `vigilsutra exposure <RULE-ID or fingerprint> [path]` | Steps for one exposed credential. `--disclose` writes a private note without the value |
| `vigilsutra ingest <file> --type <t>` | Judge a `tfplan` or `k8s` export, or list `sarif` or `prowler` results |
| `vigilsutra brief [path]` | What is new or worse since the last run. `--state`, `--inventory-from <sbom.json>`, `--fail-on` |
| `vigilsutra ask <question>` | Package, advisory id or end-of-life question answered from local data. `--ecosystem` |
| `vigilsutra mcp [path]` | Read-only Model Context Protocol server over standard input and output |
| `vigilsutra evidence [path] --framework <f>` | Evidence bundle for `soc2`, `iso27001` or `pci`; `--sign-key`, `--state`, `--fail-on-overdue`. `evidence verify <dir>` |
| `vigilsutra image <image.tar>` | Check a `docker save` file offline; `--sbom`, `--fail-on` |
| `vigilsutra lsp [path]` | Language Server over standard input and output |
| `vigilsutra import <file>` | Carry over a Gitleaks `.toml`, a detect-secrets baseline or a TruffleHog config and say what could not be mapped. `--type`, `--policy-out <file>` (the ignore list as a new policy file), `--rules-out <file>` (rules as a new `--rules` file). Never overwrites, never runs a command |
| `vigilsutra verify-install <file>` | Check a downloaded release file against the `SHA256SUMS` of the same release (`--sums <file>`). Proves the bytes match the list, not who built it; the output names the `gh attestation verify` command for that |
| `vigilsutra vex <results.json>` | OpenVEX file to edit; apply it with `audit --vex <file>` |

How each works, with limits: [after the scan](https://github.com/shahvatsalofficial/vigilsutra/blob/main/docs/response.md).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Finished; nothing reached the `--fail-on` threshold |
| `1` | A finding reached the threshold, or `verify` found new findings |
| `2` | Usage error, for example a bad flag or an invalid policy |
| `3` | The scan did not finish and `--fail-on` was set |
| `4` | Internal error: please report it |

## Files it reads and writes

```diagram
pipeline
```

| Reads | Writes |
|---|---|
| Files inside the folder you name (never outside, never through links) | `vigilsutra-report/` when you ask or run interactively |
| `.vigilsutra.yml` and any baseline or advisory file you name | `.vigilsutra.yml` from `init` |
| Git objects under `.git` (without running `git`) unless `--no-history` | A pre-commit hook from `init --hook` |
| Its own bundled advisory snapshot | Edited files only from `fix --apply` |

`audit` and the other read-only commands make no network requests and run no subprocesses. `intel sync` contacts the network only when the argument is an https URL. `watch-org` contacts GitHub only when `GITHUB_TOKEN` or `GH_TOKEN` is set. `brief --notify-url` and `watch --notify-url` POST finding counts only.

## Schedule, notify, and local pwned check

| Flag | Meaning |
|---|---|
| `--every` | Minutes between `watch` runs, from 1 to 1440. Without `--max-runs`, one run |
| `--max-runs` | Stop `watch` after n runs, from 1 to 100 |
| `--notify-url` | https URL that receives finding counts. Off unless set |
| `--with-audit` | Audit the folder that holds an ingest file, and drop ingest rows already found |

## Exact help text

```term vigilsutra --help
{{help}}
```
