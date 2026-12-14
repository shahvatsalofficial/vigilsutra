# OpenSSF Scorecard floor

[OpenSSF Scorecard](https://scorecard.dev/) grades this repository's own supply-chain habits. It does not grade the folder you scan with `vigilsutra audit`. The scan stays offline. It does not call Scorecard.

The [workflow](../.github/workflows/scorecard.yml) runs on every push to `main` and every Saturday. It uploads SARIF to code scanning. The README badge reads the live public result.

A copy you can read is [examples/github-actions/scorecard-floor.yml](../examples/github-actions/scorecard-floor.yml). The test `scorecard-floor` checks that copy against the real workflow.

## Floor

Public result on 2026-12-14T19:33:57Z for commit `c0f83260d605c7daf5356c6438435f0f7371565a`. Overall **7.2**.

`docs/scorecard-floor.json` is that result. After each Scorecard run, `node scripts/scorecard-floor.mjs results.json` fails when the overall score or any named check is below the floor. An equal score passes. A higher score passes and prints a notice to raise the floor. Never lower a number to make CI green. A score of 8 or higher is not required.

A score of `-1` means the probe did not score the check. The floor keeps `-1`. A later real score is a rise, not a reason to edit the file downward.

## Checks

| Check | Floor | Why |
|---|---|---|
| Binary-Artifacts, CI-Tests, Dangerous-Workflow, Dependency-Update-Tool, License, Packaging, SAST, Security-Policy, Vulnerabilities | 10 | Passing on this scan |
| Token-Permissions | 9 | Release and SARIF upload use write scopes |
| Pinned-Dependencies | 8 | Actions are pinned to a commit. One install is not pinned by hash |
| Signed-Releases | 8 | Recent releases carry a signed artifact. Older releases were not rewritten |
| CII-Best-Practices | 2 | The Best Practices form is in progress. Passing, Silver, and Gold are not awarded |
| Code-Review | 0 | Approving reviews from another person are not what this probe counted |
| Contributors | 0 | Scorecard sees no separate organizations. None were invented |
| Fuzzing | 0 | In-repo fuzz tests are not the integration this check counts |
| Maintained | 0 | The repository is under 90 days old. No file change moves this |
| Branch-Protection | -1 | The workflow token cannot read classic branch protection. This is not a score of 10 |

`SECURITY.md` is present (Security-Policy is 10). Gold is not claimed. shahvatsal.com was not updated from this page.
