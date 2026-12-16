<!--meta nav="Benchmark results" group="Trust" desc="Secret detection scores for VigilSutra 0.26.0 and the 2026-12-09 comparison, plus scan times, misses, and gaps that are still open."-->
# Benchmark results

Current release: **0.26.0** (2026-12-16). The comparison table and the scan times are older runs. They stay in the repository so anyone can re-run them. None of these numbers is a score on your code.

## Recheck of 0.26.0

On 2026-12-16, VigilSutra 0.26.0 was run on the same made-up secret set: 114 files, 54 secrets, 60 look-alikes. It found 54, missed 0, and raised 0 false alarms. Recall 100.0 %. Precision 100.0 %. That run was one Windows desktop and took 2284 ms. The 140 ms below is the older Linux Actions run, so the two times are not compared. Gitleaks, TruffleHog, Kingfisher, and detect-secrets were not installed for the recheck. Their rows stay on the 2026-12-09 run.

0.25.0 and 0.26.0 did not change scan rules. 0.20.0 did add `VS-SECRET-028` (Supabase `sb_secret_`) and `VS-SECRET-029` (a Cloudflare API token assignment). This set does not contain those shapes, so the recheck does not prove the new rules.

## Finding made-up secrets

Measured on 2026-12-09 in GitHub Actions on Linux. VigilSutra in that run was 0.18.0. A small set of 114 files. 54 hold a made-up secret in the shape of 18 kinds of real ones. 60 are look-alikes that are not secrets, such as placeholders, hashes and ids.

| Tool | Version | Recall | Precision | Found | Missed | False alarms | Time |
|---|---|---|---|---|---|---|---|
| VigilSutra | 0.18.0 | 100.0 % | 100.0 % | 54 | 0 | 0 | 140 ms |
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

- VigilSutra 0.18.0 missed nothing in this set and raised no false alarm. The 0.26.0 recheck did the same.
- Gitleaks 8.30.1 missed anthropic-key, database-url-password, and telegram-bot-token. It raised a false alarm on public-key-id.
- Kingfisher 2.22.0 missed anthropic-key, database-url-password, openai-key, private-key, telegram-bot-token, and twilio-key. No false alarm.
- TruffleHog 3.100.1 missed anthropic-key, aws-access-key-id, google-api-key, openai-key, private-key, pypi-token, shopify-token, telegram-bot-token, and twilio-key. No false alarm.
- detect-secrets 1.5.0 listed no file. That is a zero on this set with default rules and no network check. It does not say the tool is bad.

## Scan time on large repositories

Shallow clones, read-only, on one Windows desktop. No run stopped early.

| Repository | Files | Time | Findings |
|---|---|---|---|
| tokio | 892 | 36.9 s | 184 |
| Kubernetes | 31085 | 290.0 s | 23389 |
| VS Code | 22037 | 346.2 s | 1635 |

A later run on the same machine fails the check when any repository is more than 20% slower. A run on another machine is recorded and not compared. These times were not re-run for 0.26.0.

## What improved after the 2026-12-09 table

- 0.20.0 added two secret rules and seven other rules. A gate at `--fail-on medium` can newly fail. The made-up secret recheck on 0.26.0 still found every file in this set.
- 0.24.0 records the v0.1.0 study commits for NodeGoat, Juice Shop, and DVWA. A weekly job fails if VigilSutra recall or precision on this made-up set drops below 95%. That job is not a score for those three repositories.
- 0.25.0 locks the OpenSSF Scorecard floor at 7.2, the public result on 2026-12-14. A drop fails. A higher score passes. A score of 8 is not required. Gold is not claimed.
- 0.26.0 makes the GitHub Action and the reusable workflow download the signed hourly intel bundle, check the hash and the signature, and import it before the audit. The audit then matches that bundle to the lockfiles in the folder. The audit command does not open a connection. Set `intel: false` to keep the snapshot shipped in the package. A local command still uses that snapshot, dated 2026-11-29, until a newer file is imported. Pins older than v0.26.0 do not download the bundle.

## Gaps still open

- The 18-repository study (Juice Shop, NodeGoat, TerraGoat, Kubernetes Goat, Django, Prometheus, and the rest) was not re-run after version 0.1.x. Recall on NodeGoat, Juice Shop, and DVWA is unknown.
- Those older labels were made by the maintainer's AI assistant, not by an independent person. No independent human label file was added.
- This secret set is made up. Real code has other shapes. A clean row here is not proof a project is safe.
- Gitleaks, TruffleHog, Kingfisher, and detect-secrets were not re-run on 2026-12-16.
- Large-repository times were not re-run for 0.26.0.
- Line coverage was not remeasured after 2026-12-08: 96.01% lines and 80.98% branches, version 0.18.0.
- OpenSSF Best Practices passing is not awarded. Silver is not awarded. Gold is not claimed.
- shahvatsal.com was not updated.
