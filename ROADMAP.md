# Roadmap

Plans, not promises. Order may change; nothing here is implemented unless the README feature matrix says so. The current release is 0.27.1. What shipped is in CHANGELOG.md. The advisory snapshot in this package is dated 2026-11-29.

## Shipped in 0.4.0
- SHA-1 and SHA-256 git history until the time limit. The 200-commit and 2,500-blob caps are gone. Blobs over 1 MiB are skipped.
- Offline advisory match against the 2026-11-07 OSV snapshot (`VS-SUPPLY-004`).
- `vigilsutra sbom` (CycloneDX 1.6) and `vigilsutra fix` (dry-run unless `--apply`).
- Relative-import name tracking for `VS-CODE-001`. Object fields, dynamic imports, and call returns stay untracked.

## Shipped in 0.3.0
- Git-history secret scan, `--since`, `--staged`, and a pre-commit hook.
- Manifest rules `VS-SUPPLY-001` through `003`.
- Waivers with owner and an inclusive expiry date.
- File-copy adapters for Cursor, Codex, Gemini CLI, and Copilot. In-IDE invocation is still not automated-tested.

## Later
- Matching distribution packages of container images against advisories; a VS Code extension; single-file binaries; control mapping to CIS; OWASP categories on rules.
- Optional local-LLM adapters with an explicit redacted-content preview.
- Recall on NodeGoat, Juice Shop, and DVWA stays unpublished. Finding counts on the 18 study commits were re-scanned on 2026-12-16. An independent human must add `benchmarks/labels/<repo>.json` before a recall number is published. An assistant does not write that file. The synthetic secret corpus has a weekly regression gate.
- An independent human review of the product. The 2026-11-01 review was not independent, and 0.27.1 does not add one.
- OpenSSF passing, Silver, and Gold are not claimed. The Scorecard floor stays 7.2. A drop fails. A score of 8 is not required.

## Non-goals
Exploitation, credential testing, deleting secrets automatically, telemetry, mandatory accounts or cloud services.
