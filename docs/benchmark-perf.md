# Large-repository timing

Measured 2026-12-09 on one Windows desktop, Node v24.15.0. Shallow clones. The scan reads the worktree only, uses the advisory snapshot shipped in the package, and ignores the repository's own policy. File cap 500000. Time cap 45 minutes. None of the three runs stopped early.

| Repository | Commit | Files | Time | Findings |
|---|---|---|---|---|
| tokio-rs/tokio | `feddb7f71e17f7506df1119f9be10f8fdff78ca6` | 892 | 36.9 s first run, 9.4 s after the files were cached | 184 |
| kubernetes/kubernetes | `19e0a66977e5ce1d9df16fce3199cc2259d106b5` | 31085 | 290.0 s | 23389 |
| microsoft/vscode | `2db3061a722685fa020b841c4c7089d389f93400` | 22037 | 346.2 s | 1635 |

The regression gate uses the first-run times in `benchmarks/perf/baseline.json`. A later run on the same host fails when any repository is more than 20% slower. A run on another host is recorded and not compared with these numbers. The weekly GitHub Actions job uses host `github-windows` and gates against `benchmarks/perf/baseline-github-windows.json`. Two Actions runs on 2026-12-09 took 65.3 s and 50.3 s (VS Code), 39.0 s and 31.7 s (Kubernetes), 2.1 s and 1.7 s (tokio). The slower run is the baseline because shared runners vary by up to about 23%. It is two samples, not a statistical study.

Re-run one repository:

```
node benchmarks/perf/run.mjs --root <checkout> --id tokio --commit <sha> --out row.json
```
