# Secret detection benchmark

Run on 2026-12-06. Corpus: 114 small files (seed 1), 54 with a made-up credential in the documented shape of 18 kinds of real ones and 60 look-alikes that are not secrets (placeholders, hashes, ids, references to a secret store).

| Tool | Version | Recall | Precision | F1 | Found | Missed | False alarms | Time |
|---|---|---|---|---|---|---|---|---|
| VigilSutra | 0.18.0 | 100.0 % | 100.0 % | 100.0 % | 54 | 0 | 0 | 1079 ms |

- Gitleaks: not run: not installed on this machine
- TruffleHog: not run: not installed on this machine
- detect-secrets: not run: not installed on this machine

**VigilSutra** missed: nothing. False alarms on: nothing.

## How to read this

- The unit is a file: a secret file counts as found when the tool reports anything in it, and a look-alike file counts as a false alarm when the tool reports anything in it.
- The credentials are synthetic. Real code has other shapes, other contexts and entropy-only secrets, so this measures one narrow thing, not overall quality. Other tools may be tuned for what this corpus does not contain.
- Tools were run with their default rules and without network verification. Scanners that are not installed where this was run are not in the table.
- Re-run it: `node benchmarks/secrets/run.mjs` (VigilSutra always, any other supported scanner that is on your PATH).
