# OpenSSF Best Practices

Project [17570](https://www.bestpractices.dev/en/projects/17570). Fetched 2026-12-14.

| Level | Form | Awarded |
|---|---|---|
| Passing | 93% | No. `badge_level` is `in_progress`. `achieve_passing` is unmet. |
| Silver | 0% | No. |
| Gold | 4% of gold criteria have any mark | No. Gold is not claimed. |

This page is evidence for the form. It is not the badge. The form is filled by the project owner. Nothing below was submitted from this repository.

Scorecard floor is 7.2 from the public result on 2026-12-14 (commit `c0f8326`). A drop fails. A score of 8 or higher is not required. See [scorecard.md](../scorecard.md).

## What blocks an award

Silver cannot be marked achieved until every Silver MUST is met, including Passing.

These stay unmet. Do not tick them.

| Criterion | Level | Why it stays unmet |
|---|---|---|
| `access_continuity` | Silver MUST | [GOVERNANCE.md](../../GOVERNANCE.md) says continuity is unmet. No second npm publisher is recorded. A write login with a similar name is not a second organization. |
| `regression_tests_added50` | Silver MUST | The ratio of bug fixes in the last six months that added a regression test was not counted. |
| `test_statement_coverage80` | Silver MUST | The last line-coverage run is 96.00% lines and 80.77% branches on 2026-12-16, Node v24.15.0, Windows, 0.26.0 scanner. 0.27.1 does not change scan rules. Node reports lines, not a separate statement column. The 2026-12-08 run was 96.01% lines and 80.98% branches at commit `4586d93`, version 0.18.0. |
| `bus_factor` | Silver SHOULD, Gold MUST | Same reason as continuity. A SHOULD does not by itself block Silver. It does block Gold. |
| `version_tags_signed` | Silver SUGGESTED | Git tags are not signed. The release signature is the Sigstore build attestation in [releasing.md](../releasing.md). |
| Every Gold MUST | Gold | Not claimed. Includes a second independent reviewer, required two-person review, 2FA evidence, an independent security review, 90% statement coverage, and a third-party reproducible build. |

`achieve_passing` and `achieve_silver` stay unmet on the form until the owner saves the criteria that already have evidence.

## Passing criteria still blank on the form

These four are MUST. The repository already has the evidence. The form field is still `?`.

| Criterion | Evidence | Suggested answer |
|---|---|---|
| `report_archive` | [GitHub issues](https://github.com/shahvatsalofficial/vigilsutra/issues) stay public after they are closed. | Met |
| `vulnerability_report_process` | [SECURITY.md](../../SECURITY.md) | Met |
| `vulnerability_report_private` | Private report: [new advisory](https://github.com/shahvatsalofficial/vigilsutra/security/advisories/new). Public issues are refused for security bugs. | Met |
| `static_analysis` | CodeQL (`security-extended`) on push and pull request. Workflow `analyze`. | Met |

`contribution_requirements` is SHOULD at Passing. [CONTRIBUTING.md](../../CONTRIBUTING.md) states what is accepted. Suggested answer: Met. A SHOULD does not block the badge.

## Silver MUST criteria with evidence

Suggested answer Met, except the three in the table above.

| Criterion | Evidence |
|---|---|
| `governance` | [GOVERNANCE.md](../../GOVERNANCE.md) |
| `code_of_conduct` | [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md) |
| `roles_responsibilities` | Roles table in [GOVERNANCE.md](../../GOVERNANCE.md) |
| `documentation_roadmap` | [ROADMAP.md](../../ROADMAP.md). Plans, not promises. |
| `documentation_architecture` | [README](../../README.md) section "How it works" |
| `documentation_security` | [security-model.md](../security-model.md), [threat-model.md](../threat-model.md), [assurance-case.md](assurance-case.md) |
| `documentation_quick_start` | [README](../../README.md) section "Run it in 60 seconds" |
| `documentation_current` | README status, CHANGELOG, and this page match 0.27.1. The coverage figure is the 2026-12-16 run. |
| `documentation_achievements` | [CHANGELOG.md](../../CHANGELOG.md). No badge is claimed that the form has not awarded. |
| `sites_password_security` | The docs site and the npm page do not accept a password. If the form allows N/A, use N/A. |
| `maintenance_or_update` | [SECURITY.md](../../SECURITY.md) response targets and releases through 0.27.1. The repository is not a year old. Do not claim a year of history. |
| `vulnerability_report_credit` | [SECURITY.md](../../SECURITY.md). A reporter who wants credit is named. One who does not is left unnamed. |
| `vulnerability_response_process` | Acknowledge in 7 days, confirm or reject in 14. No fixed fix time. [SECURITY.md](../../SECURITY.md) |
| `coding_standards` | [CONTRIBUTING.md](../../CONTRIBUTING.md) |
| `coding_standards_enforced` | `tsc` with `strict` fails the pull request. `npm test` is required on `main`. |
| `build_standard_variables` | `npm run build` is `tsc -p tsconfig.json`. |
| `build_non_recursive` | One TypeScript project. Not a recursive make. |
| `build_repeatable` | The release workflow packs twice and requires the same files. A rebuild outside GitHub Actions has not been verified. |
| `installation_common` | `npm install -g vigilsutra` and `npx vigilsutra`. [README](../../README.md) |
| `installation_standard_variables` | npm. |
| `installation_development_quick` | [CONTRIBUTING.md](../../CONTRIBUTING.md) setup. |
| `external_dependencies` | Zero runtime dependencies. Build tools are devDependencies in `package.json` and `package-lock.json`. |
| `dependency_monitoring` | Dependabot for Actions, Docker, and npm. |
| `updateable_reused_components` | Dependabot opens update pull requests. The published package has no runtime dependency to vendor. |
| `automated_integration_testing` | `npm test` runs the CLI, not only unit checks. |
| `test_policy_mandated` | [CONTRIBUTING.md](../../CONTRIBUTING.md). A rule needs a bad case and a safe case. CI enforces the suite. |
| `implement_secure_design` | [assurance-case.md](assurance-case.md) |
| `crypto_credential_agility` | The auditor does not store a user credential. `watch-org` uses a token for that run and does not write it. Suggested answer: N/A if the form allows it. |
| `crypto_certificate_verification` | `audit` opens no connection. `extras/notify.mjs` and `extras/watch-org.mjs` use Node's HTTPS client, which checks the server certificate. |
| `crypto_verification_private` | No private certificate store. Node's default trust store. |
| `signed_releases` | npm provenance and the Sigstore attestation. [releasing.md](../releasing.md). This is not a signed git tag. |
| `input_validation` | The CLI checks flag types and bounds before it scans. A bad value names the problem and exits 2. |
| `assurance_case` | [assurance-case.md](assurance-case.md). This is not an independent security review. |

## Gold

Do not mark Gold. Do not mark a Gold task merged because this page exists.

Gold still needs, among other MUST criteria: `achieve_silver`, `bus_factor`, an unassociated contributor, per-file copyright and license on every file, small tasks for new contributors, 2FA evidence, two-person review on every change, a reproducible build checked by someone else, 90% statement coverage and 80% branch coverage on a current run, TLS requirements where Gold makes them MUST, a hardened project site, and an independent security review. None of that is claimed here.
