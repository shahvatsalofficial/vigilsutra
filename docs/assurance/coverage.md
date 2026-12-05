# Test coverage

Measured with Node's built-in coverage (`node --test --experimental-test-coverage`) over the compiled `dist/` of the whole suite, including code reached through the CLI subprocess tests. Raw output: [coverage-raw.txt](coverage-raw.txt). 0.17.0 source, date 2026-12-06, Windows 11, Node 24.15.

| Metric | Value |
|---|---|
| Tests | 349 (347 passed, 0 failed, 2 skipped) |
| Line coverage | **96.64 %** |
| Branch coverage | **81.07 %** |
| Function coverage | **96.10 %** |

| File | Lines | Branches |
|---|---|---|
| `engine.js` | 99.23 % | 95.06 % |
| `policy.js` | 100.00 % | 91.67 % |
| `rules/secrets.js` | 100.00 % | 100.00 % |
| `rules/code.js` | 100.00 % | 98.00 % |
| `rules/infra.js` | 99.76 % | 96.79 % |
| `rules/supply.js` | 96.86 % | 86.67 % |
| `advisories.js` | 98.21 % | 81.08 % |
| `components.js` | 98.79 % | 91.98 % |
| `intel.js` | 96.24 % | 76.84 % |
| `image.js` | 92.27 % | 83.21 % |
| `ingest.js` | 94.71 % | 66.67 % |
| `brief.js` | 96.43 % | 74.67 % |
| `evidence.js` | 97.74 % | 60.00 % |
| `vex.js` | 97.40 % | 80.39 % |
| `mcp.js` | 94.34 % | 85.42 % |
| `lsp.js` | 91.97 % | 62.75 % |
| `lookup.js` | 79.17 % | 41.82 % |
| `stack.js` | 86.63 % | 78.99 % |
| `cli.js` | 93.80 % | 45.89 % |
| `adapters.js` | 87.61 % | 70.83 % |
| `git-index.js` | 93.86 % | 55.34 % |
| `git-objects.js` | 92.31 % | 66.67 % |
| `scope.js` | 98.00 % | 88.37 % |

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
