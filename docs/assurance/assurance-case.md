# Assurance case

This page collects the argument that VigilSutra's security requirements are met, and the places they are not. It does not add a claim beyond the pages it links.

## Threat model

[Threat model](../threat-model.md). Assets are the source and secrets on the user's disk, report integrity, and trust in findings. The trust boundary is the scanned folder: everything inside it is untrusted input. That page lists each threat, the control, and whether a test covers it.

## Trust boundaries

- Scanned repository content is untrusted. The engine reads it as text and does not follow symlinks or junctions. See the threat model and the [security model](../security-model.md).
- `src/` does not import a network module, call `fetch`, or use `child_process`. A test enforces that. An intel bundle is data from outside the scan. It is checked before use (signature, schema, hash, and path) and checked again on each audit. A bad bundle is refused and the shipped snapshot is used. See "Intel bundles" in the threat model.
- Reports are output. HTML escapes untrusted text. Secret spans are removed before excerpts are built.

## Secure design

The [security model](../security-model.md) names each design rule and the mechanism: a read-only scan, no network from `src/`, no execution of scanned files, scope confinement, resource limits, redaction, report escaping, and installs that do not overwrite a file unless asked. The scan needs no network and no shell. A bad intel bundle fails closed. Paths go through the scope manager.

## Common implementation weaknesses

Countered, with the tests named in the security model and the threat model:

- Path traversal and link escape. Links are not followed. Writes do not follow a link inside the scanned project. That write bug was fixed in 0.13.0. See [security advisories](../security-advisories.md).
- Injection into an HTML report. Untrusted text is escaped, and the report ships a restrictive content-security policy.
- Secret leakage into a report. Spans are redacted, then scrubbed again.
- Unbounded input. Size, file-count, and time limits.
- Supply chain of this tool. No runtime dependencies. `npm audit` runs in the quality workflow.

These are not countered, and this page does not claim they are: obfuscated secrets, a match split across the 2,000-character window, a formal proof that every regex is safe from ReDoS, an operating-system sandbox, and a live advisory feed. The security model lists those gaps.

## What this is not

There is no independent security review. The internal review is the maintainer's own review. See [internal-review.md](internal-review.md) and [REVIEW-REQUEST.md](REVIEW-REQUEST.md).
