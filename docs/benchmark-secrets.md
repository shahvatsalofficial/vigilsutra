# Secret detection benchmark

Current release is 0.27.1. The VigilSutra row below is the 0.27.0 recheck (same scan rules), run on 2026-12-16 on one Windows desktop: 54 found, 0 missed, 0 false alarms, 562 ms. An earlier pass the same day on 0.26.0, while other scans were running, took 2284 ms and scored the same. 0.27.1 does not change scan rules. The other tools were not installed for this recheck. Their rows stay the 2026-12-09 Linux Actions run. The old VigilSutra time on that run was 140 ms at version 0.18.0. Do not compare the times.

Corpus: 114 small files (seed 1), 54 with a made-up credential in the documented shape of 18 kinds of real ones and 60 look-alikes that are not secrets (placeholders, hashes, ids, references to a secret store). The VigilSutra row was remeasured on 2026-12-16. The other rows were run on 2026-12-09.

| Tool | Version | Recall | Precision | F1 | Found | Missed | False alarms | Time |
|---|---|---|---|---|---|---|---|---|
| VigilSutra | 0.27.0 | 100.0 % | 100.0 % | 100.0 % | 54 | 0 | 0 | 562 ms |
| Gitleaks | 8.30.1 | 83.3 % | 93.8 % | 88.2 % | 45 | 9 | 3 | 537 ms |
| TruffleHog | trufflehog 3.100.1 | 50.0 % | 100.0 % | 66.7 % | 27 | 27 | 0 | 2100 ms |
| detect-secrets | 1.5.0 | 0.0 % | 100.0 % | 0.0 % | 0 | 54 | 0 | 342 ms |
| Kingfisher | kingfisher 2.22.0 | 66.7 % | 100.0 % | 80.0 % | 36 | 18 | 0 | 11340 ms |


**VigilSutra** missed: nothing. False alarms on: nothing.

**Gitleaks** missed: anthropic-key, database-url-password, telegram-bot-token. False alarms on: public-key-id.

**TruffleHog** missed: anthropic-key, aws-access-key-id, google-api-key, openai-key, private-key, pypi-token, shopify-token, telegram-bot-token, twilio-key. False alarms on: nothing.

**detect-secrets** missed: anthropic-key, aws-access-key-id, database-url-password, digitalocean-token, github-fine-grained, github-token, google-api-key, huggingface-token, npm-token, openai-key, private-key, pypi-token, sendgrid-key, shopify-token, slack-bot-token, stripe-live-key, telegram-bot-token, twilio-key. False alarms on: nothing.

**Kingfisher** missed: anthropic-key, database-url-password, openai-key, private-key, telegram-bot-token, twilio-key. False alarms on: nothing.

## How to read this

- The unit is a file: a secret file counts as found when the tool reports anything in it, and a look-alike file counts as a false alarm when the tool reports anything in it.
- The credentials are synthetic. Real code has other shapes, other contexts and entropy-only secrets, so this measures one narrow thing, not overall quality. Other tools may be tuned for what this corpus does not contain.
- Tools were run with their default rules and without network verification. A score of zero means that tool's report listed no file. Scanners that are not installed where this was run are not in the table.
- Re-run it: `node benchmarks/secrets/run.mjs` (VigilSutra always; Gitleaks, TruffleHog, detect-secrets and Kingfisher when they are on PATH). Kingfisher is run with `--no-validate` and `--no-update-check`.
