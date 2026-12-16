# Test coverage

Measured with Node's built-in coverage (`node --test --experimental-test-coverage`) over the compiled `dist/` of the whole suite, including code reached through the CLI subprocess tests. Node reports line coverage, not a separate statement column. 0.26.0 scanner, date 2026-12-16, Windows, Node v24.15.0. 0 failed. 0.27.0 changes the version constant and these docs. It does not change scan rules.

| Metric | Value |
|---|---|
| Tests | 407 (405 passed, 0 failed, 2 skipped) |
| Line coverage | **96.00 %** |
| Branch coverage | **80.77 %** |
| Function coverage | **95.60 %** |

The 2026-12-08 run (0.18.0 at `4586d93`, 368 tests, 96.01 % lines, 80.98 % branches, 95.98 % functions) is the previous measurement. The per-file rows below are the 2026-12-16 run for the same files that page used to list. Files still under 80 % branch include `cli.js` 43.08 %, `lookup.js` 44.44 %, `verify-file.js` 50.00 %, `archive.js` 51.35 %, `git-index.js` 57.80 %, `evidence.js` 60.00 %, and `git-objects.js` 66.93 %. The project total is what the table above records. No minimum is enforced in CI.

| File | Lines | Branches |
|---|---|---|
| `engine.js` | 99.72 % | 96.58 % |
| `policy.js` | 100.00 % | 91.82 % |
| `rules/secrets.js` | 100.00 % | 100.00 % |
| `rules/code.js` | 100.00 % | 98.04 % |
| `rules/infra.js` | 99.76 % | 96.83 % |
| `rules/supply.js` | 97.33 % | 87.23 % |
| `advisories.js` | 98.28 % | 81.33 % |
| `components.js` | 98.80 % | 92.51 % |
| `intel.js` | 96.30 % | 76.84 % |
| `image.js` | 92.98 % | 84.71 % |
| `ingest.js` | 96.07 % | 63.04 % |
| `brief.js` | 95.94 % | 70.79 % |
| `evidence.js` | 97.79 % | 60.00 % |
| `vex.js` | 97.53 % | 80.39 % |
| `mcp.js` | 94.69 % | 86.00 % |
| `lsp.js` | 92.47 % | 64.29 % |
| `lookup.js` | 81.88 % | 44.44 % |
| `stack.js` | 87.14 % | 79.67 % |
| `cli.js` | 92.42 % | 43.08 % |
| `adapters.js` | 88.03 % | 70.83 % |
| `git-index.js` | 93.94 % | 57.80 % |
| `git-objects.js` | 92.36 % | 66.93 % |
| `scope.js` | 98.24 % | 90.57 % |

Earlier runs: 95.38 % lines on 126 tests (0.4.0, 2026-11-07) and 98.36 % on 94 tests (2026-11-01). The code has grown a lot since, so the figures do not compare one to one.

## How to read this

- Coverage shows which code ran, not that it is correct.
- Branch coverage is lowest in `lookup.js`, `cli.js`, `archive.js` and `verify-file.js`. `git-objects.js` and `git-index.js`, which read untrusted repository data, are also below average.
- The two skipped tests need symlinks, which this Windows machine cannot create. Linux CI runs them.
- The image reader is tested on archives built by the tests, not on images from a real Docker daemon.
- No minimum threshold is enforced in CI.
- No mutation testing has been done.

## Reproduce

Node 22 or later:

```bash
npm ci && npm run build
node --test --experimental-test-coverage --test-coverage-include="dist/**" test/*.test.mjs
```
