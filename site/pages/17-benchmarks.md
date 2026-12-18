<!--meta nav="Benchmark results" group="Trust" desc="Secret detection scores, the 2026-12-16 large-repo times, the 18-repo finding counts, and the limits this release does not publish."-->
# Benchmark results

Current release: **0.27.1**. The VigilSutra row in the secret table is the 0.27.0 recheck (same scan rules). The other tools stay the 2026-12-09 Linux run. The large-repo times and the 18-repo finding counts below were remeasured on 2026-12-16. 0.27.1 does not change scan rules. None of these numbers is a score on your code. The audit command does not open a connection.

## Recheck of 0.27.0

On 2026-12-16, VigilSutra 0.27.0 was run on the same made-up secret set: 114 files, 54 secrets, 60 look-alikes. It found 54, missed 0, and raised 0 false alarms. Recall 100.0 %. Precision 100.0 %. That run was one Windows desktop and took 562 ms. An earlier pass the same day on 0.26.0 took 2284 ms and scored the same. The 140 ms figure is the older Linux Actions run of 0.18.0, so the times are not compared. Gitleaks, TruffleHog, Kingfisher, and detect-secrets were not installed for the recheck. Their rows stay on the 2026-12-09 run.

0.25.0, 0.26.0, 0.27.0, and 0.27.1 did not change scan rules. 0.20.0 did add `VS-SECRET-028` (Supabase `sb_secret_`) and `VS-SECRET-029` (a Cloudflare API token assignment). This set does not contain those shapes, so the recheck does not prove the new rules.

## Finding made-up secrets

VigilSutra in this table is 0.27.0, measured on 2026-12-16 on one Windows desktop. The other rows were measured on 2026-12-09 in GitHub Actions on Linux. A small set of 114 files. 54 hold a made-up secret in the shape of 18 kinds of real ones. 60 are look-alikes that are not secrets, such as placeholders, hashes and ids.

| Tool | Version | Recall | Precision | Found | Missed | False alarms | Time |
|---|---|---|---|---|---|---|---|
| VigilSutra | 0.27.0 | 100.0 % | 100.0 % | 54 | 0 | 0 | 562 ms |
| Gitleaks | 8.30.1 | 83.3 % | 93.8 % | 45 | 9 | 3 | 537 ms |
| Kingfisher | 2.22.0 | 66.7 % | 100.0 % | 36 | 18 | 0 | 11340 ms |
| TruffleHog | 3.100.1 | 50.0 % | 100.0 % | 27 | 27 | 0 | 2100 ms |
| detect-secrets | 1.5.0 | 0.0 % | 100.0 % | 0 | 54 | 0 | 342 ms |

How to read it:

- A file counts as found when the tool reports anything in it.
- A score of zero means that tool's report listed no file. It does not say the tool is bad. Every tool ran with its default rules and no network checks.
- The secrets are made up. Real code has other shapes and secrets that only look random. This measures one narrow thing.
- The set and the script are in the repository, so anyone can re-run it and disagree.

## What that 2026-12-09 run missed

- VigilSutra 0.27.0 missed nothing in this set and raised no false alarm. The 0.18.0 Linux run and the 0.26.0 recheck did the same.
- Gitleaks 8.30.1 missed anthropic-key, database-url-password, and telegram-bot-token. It raised a false alarm on public-key-id.
- Kingfisher 2.22.0 missed anthropic-key, database-url-password, openai-key, private-key, telegram-bot-token, and twilio-key. No false alarm.
- TruffleHog 3.100.1 missed anthropic-key, aws-access-key-id, google-api-key, openai-key, private-key, pypi-token, shopify-token, telegram-bot-token, and twilio-key. No false alarm.
- detect-secrets 1.5.0 listed no file. That is a zero on this set with default rules and no network check. It does not say the tool is bad.

## Scan time on large repositories

Read-only, history off, on one Windows desktop. No run in this table stopped early.

| Repository | Files | Time | Findings |
|---|---|---|---|
| tokio | 892 | 16.7 s | 184 |
| Kubernetes | 31085 | 219.3 s | 23389 |
| VS Code | 22041 | 238.1 s | 1639 |

Remeasured 2026-12-16 on one Windows desktop, Node v24.15.0, same commits as 2026-12-09. History was off. No run in this table stopped early. A later run on the same machine fails the check when any repository is more than 20% slower. A run on another machine is recorded and not compared. An earlier VS Code run the same day hit the 45-minute cap while other scans were still going. That truncated run was discarded. The row above is the idle re-run.

## Same 18 commits, scanned again

The labeled study from version 0.1.x is unchanged. On 2026-12-16 the 0.26.0 scanner read those same commits again, with history off and the project policy ignored. Nothing was executed. No run stopped early. These are finding counts, not recall, and not a false-positive rate. Desktop times are in `benchmarks/rescan-2026-12-16.json`. They are not the old CI times.

| Repository | Files | Findings on 2026-12-16 | Findings in the 0.1.x study |
|---|---|---|---|
| juice-shop/juice-shop | 1174 | 258 | 221 |
| OWASP/NodeGoat | 103 | 161 | 20 |
| appsecco/dvna | 128 | 6 | 3 |
| bridgecrewio/terragoat | 66 | 202 | 26 |
| madhuakula/kubernetes-goat | 243 | 201 | 36 |
| we45/Vulnerable-Flask-App | 18 | 37 | 20 |
| digininja/DVWA | 233 | 55 | 20 |
| expressjs/express | 216 | 22 | 1 |
| pallets/flask | 231 | 18 | 4 |
| psf/requests | 124 | 8 | 8 |
| docker/awesome-compose | 447 | 268 | 36 |
| actions/starter-workflows | 503 | 21 | 14 |
| terraform-aws-modules/terraform-aws-vpc | 111 | 83 | 78 |
| kubernetes/examples | 453 | 320 | 33 |
| modelcontextprotocol/servers | 357 | 76 | 58 |
| fastify/fastify | 397 | 25 | 22 |
| django/django | 5707 | 207 | 191 |
| prometheus/prometheus | 1713 | 87 | 23 |

The count went up because later releases added rules. A higher count is not a better recall number.

## What improved after the 2026-12-09 table

- 0.20.0 added two secret rules and seven other rules. A gate at `--fail-on medium` can newly fail. The made-up secret recheck on 0.27.0 still found every file in this set.
- 0.24.0 records the v0.1.0 study commits for NodeGoat, Juice Shop, and DVWA. A weekly job fails if VigilSutra recall or precision on this made-up set drops below 95%. That job is not a score for those three repositories.
- 0.25.0 locks the OpenSSF Scorecard floor at 7.2, the public result on 2026-12-14. A drop fails. A higher score passes. A score of 8 is not required. Gold is not claimed.
- 0.26.0 makes the GitHub Action and the reusable workflow download the signed hourly intel bundle, check the hash and the signature, and import it before the audit. The audit then matches that bundle to the lockfiles in the folder. The audit command does not open a connection. Set `intel: false` to keep the snapshot shipped in the package. A local command still uses that snapshot, dated 2026-11-29, until a newer file is imported. Pins older than v0.26.0 do not download the bundle.
- 0.27.0 does not change scan rules. It records the 2026-12-16 remeasure: large-repo times, 18-repo finding counts, and line coverage. Recall is not published. Gold is not claimed. shahvatsal.com is not updated.
- 0.27.1 does not change scan rules. It bumps CI `actions/setup-node` to 7.2.0 and the package version. Recall is not published. Gold is not claimed. shahvatsal.com is not updated.

## Limits that stay

- Recall on NodeGoat, Juice Shop, and DVWA is not published. The 2026-12-16 scan counted findings. It did not score missed issues. `benchmarks/labels/` has no independent human file. An assistant does not write `labelledBy`. The old labels were made by the maintainer's AI assistant, and the scorer rejects that.
- This secret set is made up. A clean row here is not proof a project is safe. Gitleaks, TruffleHog, Kingfisher, and detect-secrets were not re-run on 2026-12-16.
- Line coverage on 2026-12-16, Node v24.15.0, Windows, 0.26.0 scanner: 96.00% lines, 80.77% branches, 95.60% functions. 405 tests passed, 2 skipped, 0 failed. 0.27.1 does not change scan rules. The 2026-12-08 run (96.01% lines, 80.98% branches, version 0.18.0) stays in the history.
- OpenSSF Best Practices passing is not awarded. Silver is not awarded. Gold is not claimed. The Scorecard floor stays 7.2. A drop fails. A score of 8 is not required.
- shahvatsal.com is a different site. This release updates the docs site in this repository. It does not update shahvatsal.com.
