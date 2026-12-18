# Human labels for NodeGoat, Juice Shop, and DVWA

ClickUp task `14yh2xk1r32` needs an independent human to label findings at file:line on pinned commits of OWASP/NodeGoat, juice-shop/juice-shop, and digininja/DVWA.

`benchmarks/pins.json` records the three commits from the v0.1.0 study in `docs/assurance/benchmark.md`. A pin is not a recall number.

`benchmarks/labels-v0.1.0.json` and the holdout files were labeled by the maintainer's AI assistant. `benchmarks/score.mjs` rejects that `labelledBy` text. Those files do not satisfy this task.

## How to add a label file

Open a pull request that adds `benchmarks/labels/<repo>.json`:

```json
{
  "labelledBy": "Your name, and that you are not the maintainer",
  "commit": "the pin from benchmarks/pins.json",
  "closed": false,
  "expected": [
    { "repo": "OWASP/NodeGoat", "path": "app.js", "line": 10, "ruleId": "VS-CODE-001" }
  ]
}
```

`labelledBy` must not say assistant, AI, Claude, or maintainer. `closed: true` means the list is the whole set, so extra findings count as false positives. Leave `closed` false when the list is only the issues you checked.

`node --input-type=module` can call `scoreFindings` from `benchmarks/score.mjs` against a scan of that same commit. This repository does not publish a recall number for these three repos until that file exists.

The weekly secret-benchmark workflow fails when VigilSutra recall or precision on the synthetic secret corpus drops below 0.95. That corpus is made-up credentials. It is not NodeGoat, Juice Shop, or DVWA.

## Decision for 0.27.0

The 2026-12-16 rescan counted findings on the pinned commits. It did not add a label file. Recall stays unpublished. An assistant must not fill `labelledBy`. ClickUp `14yh2xk1r32` stays unmet until an independent person opens the pull request above.

## Decision for 0.27.1

No new label file. 0.27.1 only bumps CI `actions/setup-node` and the package version. Recall stays unpublished.
