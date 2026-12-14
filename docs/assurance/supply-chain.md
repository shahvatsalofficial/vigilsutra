# Supply chain: dependencies, licenses, SBOM

Date 2026-12-06. Package `vigilsutra@0.18.0`.

## Runtime dependencies: none

`package.json` has no `dependencies`. Installing `vigilsutra` from npm installs one package: itself. Each release from 0.17.0 on carries its CycloneDX SBOM as `sbom.cdx.json`. The files kept here ([CycloneDX](sbom-production.cdx.json), [SPDX](sbom-production.spdx.json)) were made for 0.1.0 and list **0 components**.

## Development dependencies (build and test only, never shipped)

| Package | Version | License |
|---|---|---|
| typescript | 7.0.2 (native compiler, platform binary via `@typescript/typescript-<platform>`, Apache-2.0) | Apache-2.0 |
| @types/node | 22.20.7 (typed against Node 22 on purpose: Node 20 is end-of-life but still supported, so the types must not expose newer-only APIs) | MIT |
| undici-types (via @types/node) | 6.21.0 | MIT |

Full dev SBOM of 0.1.0: [sbom-full-dev.cdx.json](sbom-full-dev.cdx.json). All licenses are compatible with Apache-2.0 distribution.

## Known vulnerabilities

`npm audit` on 2026-12-06 reported **0** vulnerabilities ([npm-audit.json](npm-audit.json) is the 2026-11-01 output). An audit is a point-in-time check against the npm advisory database.

## Build and release integrity

| Control | State |
|---|---|
| Lockfile committed, `npm ci` in CI | yes |
| GitHub Actions pinned to commit SHAs | yes, all workflows |
| Dependabot version updates | configured weekly for Actions, Docker and npm |
| Workflow permissions | read-only by default; write permissions only on the jobs that need them |
| OpenSSF Scorecard | Floor 7.2 from the public result on 2026-12-14. A drop fails. A score of 8 is not required. [scorecard.md](../scorecard.md) |
| OpenSSF Best Practices | [project 17570](https://www.bestpractices.dev/en/projects/17570), in progress on 2026-12-14 (passing 93%, silver 0%). Not awarded. Gold not claimed. [openssf-best-practices.md](openssf-best-practices.md) |
| npm provenance (attestation linking the package to this repository and workflow) | published from GitHub Actions with Trusted Publishing; check with `npm audit signatures`. Versions 0.1.0 and 0.1.1 were uploaded by hand and have none |
| Reproducible package | from 0.17.0 the release job packs twice and requires identical files; a rebuild by a third party has not been verified |
| Package contents | 139 files in 0.18.0 (`npm pack --dry-run`); no tests. List: `files` in `package.json` |

## Reproduce

```bash
npm ci && npm audit
npm sbom --sbom-format cyclonedx --omit dev
npm pack --dry-run
```
