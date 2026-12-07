# Architecture

```mermaid
flowchart LR
  CLI[cli.ts] --> Engine[engine.ts]
  Engine --> Scope[scope.ts - read-only inventory]
  Engine --> Policy[policy.ts - .vigilsutra.yml]
  Engine --> Rules[rules/* - pattern rules]
  Engine --> Redact[redact.ts]
  Engine --> Result[(ScanResult)]
  Result --> Reporters[reporters - text json md sarif html]
  CLI --> Adapters[adapters.ts - skill install]
  Skills[agents/*/SKILL.md] -. copied by .-> Adapters
  Skills -. call .-> CLI
```

- **One engine, thin adapters.** The CLI is the only implementation of scanning. Skills tell an AI IDE how to run it and how to reason over its redacted output.
- **Scope manager** (`scope.ts`): canonicalises the root, never follows symlinks, skips binaries, enforces size, file-count and time limits, applies ignores.
- **Rules** (`rules/`): each declares id, version, severity, confidence, status, applicability and a `check` returning line hits.
- **Evidence**: the engine turns hits into findings, redacts every secret span found on a line, computes fingerprints, sorts deterministically.
- **Reporters** are pure functions of `ScanResult`.
- No runtime dependencies, no network, no subprocesses.

A plugin runtime is not built. Advisory snapshots, `vigilsutra fix`, and the agent skills are in the current release. See CHANGELOG.md.
