# Releasing (npm with provenance)

Releases publish from GitHub Actions (`.github/workflows/release.yml`) using npm Trusted Publishing, so no long-lived npm token is stored and the package carries a provenance attestation linking it to this repository and workflow run.

## One-time setup (maintainer, on npmjs.com)
1. Open the `vigilsutra` package -> Settings -> **Trusted Publisher** -> GitHub Actions.
2. Owner `shahvatsalofficial`, repository `vigilsutra`, workflow `release.yml`, environment `npm`.
3. In GitHub: Settings -> Environments -> `npm` (created automatically on first run); optionally require a reviewer.

## Each release
1. Bump the version in `package.json`, `src/engine.ts` (`VERSION`) and `CITATION.cff`; update `CHANGELOG.md`.
2. `npm test && npm run audit:self`, commit on a branch, open a pull request, wait for every check and for no open code scanning alert, merge.
3. `git tag -a vX.Y.Z -m "..." && git push origin vX.Y.Z`, then publish a GitHub release for that tag.
4. The workflow checks the tag matches `package.json`, runs tests and the self-audit, packs the package twice and requires identical files, writes a CycloneDX SBOM and `SHA256SUMS`, signs a build attestation for them, publishes that same tarball with `npm publish --provenance`, and attaches the three files and the signed attestation (`vX.Y.Z.sigstore.json`, from 0.18.0 on) to the GitHub release.
5. Verify as a user would (below), and check that `npm view vigilsutra version` shows the new version.

`main` is protected: changes arrive by pull request with every required check passing, conversations resolved, no force push and no deletion, for administrators too. GitHub refuses any third-party action not pinned to a commit SHA. Branch for a release: `release/X.Y.Z`; bump with `scripts/bump-version.mjs`, regenerate docs (`node docs/gen-rules.mjs > docs/rules.md`, `gen-man.mjs > docs/vigilsutra.1`, `gen-limits.mjs > docs/limits.md`), and re-run `node benchmarks/secrets/run.mjs --out benchmarks/secrets/results.json --markdown docs/benchmark-secrets.md`. Any assistant (Claude, Cursor, Antigravity, Codex) follows the same steps; see `AGENTS.md`.

Fallback without Trusted Publishing: create a granular npm token limited to this package, store it as the repository secret `NPM_TOKEN`, and add `NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}` to the publish step.

## Release checklist

Copy this into the pull request of the release. Every box needs a link or a command output, not a promise.

- [ ] One release holds every task planned for it; none is split across two versions
- [ ] Version bumped (`scripts/bump-version.mjs`), CHANGELOG has "Read before upgrading", ROADMAP and README status updated
- [ ] `node docs/gen-rules.mjs`, `gen-man.mjs`, `gen-limits.mjs`, `gen-plain.mjs` run; sample evidence regenerated (`examples/sample-evidence`)
- [ ] `npm test`, self-audit, `publish-check`, `doctor --prove-offline` clean
- [ ] Every required check green on the pull request, zero open code scanning alerts, zero unresolved conversations
- [ ] After the release: `npm view vigilsutra version`, `npm audit signatures` in a clean install, `vigilsutra verify-install` on the tarball, `gh attestation verify`
- [ ] JIRA: comment on every `OSC` issue with analysis, what ran, test results and gaps; statuses honest. Do not use ClickUp.

## Verify a download

The short way: download the tarball and `SHA256SUMS` from the release, then `vigilsutra verify-install vigilsutra-X.Y.Z.tgz` (it finds `SHA256SUMS` next to the file). That proves the bytes match the list. The attestation commands below prove who built them.

For releases from 0.17.0 on:

```bash
gh release download v0.17.0 --repo shahvatsalofficial/vigilsutra --dir vigilsutra-release
cd vigilsutra-release
sha256sum -c SHA256SUMS
gh attestation verify vigilsutra-0.17.0.tgz --repo shahvatsalofficial/vigilsutra
# From 0.18.0 the attestation is also a release file, for a check without the registry:
# gh attestation verify vigilsutra-0.18.0.tgz --bundle v0.18.0.sigstore.json --repo shahvatsalofficial/vigilsutra
```

For an install from npm, `npm audit signatures` checks the registry signature and the provenance. The build is reproducible in this sense: `npm ci && npm pack` of the tagged commit with the same Node and npm gives the same tarball. There are no single-file binaries and no Homebrew, winget or Scoop packages.

## Check what will be published

`vigilsutra publish-check` works out the file set `npm publish` would pack (the `files` list, or the ignore files), or with `--target docker` the build context after `.dockerignore`. Nothing is run or packed. It fails on secrets, environment and credential files, keys, database dumps and source maps, and warns about logs, tests and large files.

```json
{ "scripts": { "prepublishOnly": "vigilsutra publish-check" } }
```

Limits: character classes in ignore files are matched literally, binary files are not read for secrets, and zip64 archives are refused.

For Python, or to check exactly what was built, pass the artifact. It is unpacked in memory and never run:

```bash
python -m build
vigilsutra publish-check --archive dist/example-1.0.0-py3-none-any.whl
vigilsutra publish-check --archive dist/example-1.0.0.tar.gz
```

## Cadence and changelog

There is no fixed schedule: a release follows when a set of changes is ready. Every release has a changelog section. Changes that alter results (new or revised rules, changed exit codes or output) are listed under "Read before upgrading".
