# CI/CD usage

Pin every action to a commit SHA. A floating tag such as `@v4` is what `VS-CICD-001` reports.

```yaml
permissions:
  contents: read
  security-events: write   # only to upload SARIF
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0
    with:
      node-version: 22
  - run: npx --yes vigilsutra@0.26.0 audit . --format sarif --out vigilsutra.sarif --fail-on high --no-report
  - uses: github/codeql-action/upload-sarif@9b3254085494b55a0f7c4c2b3d2d52cc712ce370 # v4.39.1
    if: always()
    with:
      sarif_file: vigilsutra.sarif
```

This repository also ships `action.yml`. After a release tag exists, a job can call `uses: shahvatsalofficial/vigilsutra@v0.26.0` instead of `npx`. The action runs `npm ci` inside the action directory, then writes `vigilsutra.sarif`.

- In the Action, pull request and merge queue runs read `.vigilsutra.yml` from the base commit, so ignores, disabled rules and waivers added by the pull request have no effect until merged. If the base commit cannot be read, built-in defaults apply. Check out with `fetch-depth: 0` or keep the checkout credentials so the base commit can be fetched. Elsewhere, save the base copy and pass it: `git show origin/main:.vigilsutra.yml > /tmp/policy.yml`, then `--policy /tmp/policy.yml`.
- The Action can upload the result itself: set `with: { upload: "true" }` and give the job `security-events: write`. It uploads even when the gate fails. It needs Node 20 or newer on the runner.
- GitLab: `vigilsutra audit . --format gitlab --out gl-sast-report.json --no-report` and declare it under `artifacts:reports:sast`; `--format codeclimate` feeds `codequality`. Neither file is checked against GitLab's schema by this project.
- Use `--since <base-sha>` on a pull request when you want the gate to look at the change, not the whole tree. That mode does not read older history.
- Use `--baseline .vigilsutra-baseline.json` to fail only on new fingerprints.
- Use `--no-history` when the job should not read `.git/objects`.
- Reports may contain paths and redacted excerpts: keep artifact retention short and do not publish them for private repos.
- Do not audit untrusted forks with elevated tokens. VigilSutra does not execute scanned code, but the workflow around it might.

## One comment on the pull request

Set `comment: "true"` on the Action (and give the job `pull-requests: write`). VigilSutra then keeps a single comment, marked with `<!-- vigilsutra-pr-comment -->`, and edits it on each push instead of adding a new one. It lists rule names and places, never the evidence, is capped in size and links to the run. On a pull request from a fork the token is read-only, so the text goes to the job summary instead. Leave `comment` off to turn it off. `vigilsutra audit --format pr-comment --report-url <https url>` writes the same text for any CI system.

## Reusable workflow and weekly run

`.github/workflows/reusable-vigilsutra.yml` can be called with five lines:

```yaml
jobs:
  vigilsutra:
    uses: shahvatsalofficial/vigilsutra/.github/workflows/reusable-vigilsutra.yml@<commit sha> # v0.26.0
    permissions:
      contents: read
      security-events: write
      pull-requests: write
      issues: write
```

Inputs: `path`, `fail-on`, `history`, `upload`, `comment`, `issue`, `version`, `intel`, `node-version`. Outputs: `total`, `critical`, `high`. It installs the published, provenance-signed npm package of the given version. `intel` defaults to true: the job downloads `intel-latest` from this repository, checks the hash and the signature, and imports it before the scan. The scan matches that bundle to the lockfiles in the folder. The scan command does not open a connection. Set `intel: false` to use only the snapshot shipped in the package. The comment and the weekly issue need `pull-requests: write` and `issues: write` on the caller. This repository calls the workflow from `.github/workflows/audit.yml` on every pull request, with history off. On a scheduled run it keeps one open issue titled "VigilSutra weekly audit" up to date and closes it when the audit is clean. Copy [examples/github-actions/vigilsutra-weekly.yml](../examples/github-actions/vigilsutra-weekly.yml) for the weekly template. Both examples are checked by this repository's own tests.

## This repository's own checks

Besides tests, CodeQL and the self-audit, every pull request runs a quality workflow (workflow lint with actionlint, dependency advisories and signatures, generated docs up to date, site and link build, publish check, offline proof), a nightly fuzz run, dependency review, and a weekly OpenSSF Scorecard run. Branch protection on `main` needs the test, CodeQL, self-audit and image checks, forbids force pushes and deletion, applies to administrators and requires conversations to be resolved. All third-party actions are pinned to commit SHAs, and GitHub refuses any that are not.
