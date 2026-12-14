<!--meta nav="Benchmark results" group="Trust" desc="Secret detection scores for VigilSutra, Gitleaks, TruffleHog, Kingfisher and detect-secrets on a made-up set, plus scan times on three large repositories."-->
# Benchmark results

Two measurements, both run on 2026-12-09 and both reproducible from the repository. The secret scores come from a GitHub Actions run on Linux. The scan times come from one Windows desktop. Neither one is a score on your code.

## Finding made-up secrets

A small set of 114 files. 54 hold a made-up secret in the shape of 18 kinds of real ones. 60 are look-alikes that are not secrets, such as placeholders, hashes and ids.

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

## Scan time on large repositories

Shallow clones, read-only, on one Windows desktop. No run stopped early.

| Repository | Files | Time | Findings |
|---|---|---|---|
| tokio | 892 | 36.9 s | 184 |
| Kubernetes | 31085 | 290.0 s | 23389 |
| VS Code | 22037 | 346.2 s | 1635 |

A later run on the same machine fails the check when any repository is more than 20% slower. A run on another machine is recorded and not compared.

## What is not here yet

Labels made by an independent person on NodeGoat, Juice Shop and DVWA. The older labels were made by the maintainer's AI assistant, and the project says so. The weekly secret-benchmark job fails if VigilSutra recall or precision on the made-up secret set drops below 95%. That job is not a score for those three repositories.
