# Security advisories and reviews

A public ledger of security reports against VigilSutra and independent reviews. Nothing is edited or removed after publication; corrections are added as new entries.

## Advisories

| Published | Advisory | Severity | Affected | Fixed in | Found by |
|---|---|---|---|---|---|
| 2026-11-30 | [GHSA-42wx-wv3c-5q5f](https://github.com/shahvatsalofficial/vigilsutra/security/advisories/GHSA-42wx-wv3c-5q5f): output files written through links committed to the scanned project | Medium (CVSS 6.1) | `<= 0.12.0` | 0.13.0 | The project's own review |

No CVE was requested. As of 2026-11-01 no vulnerability had been reported externally.

## Fixes found by the project's own review

Ten issues found during the maintainer's internal review and by CodeQL were fixed before any external report. They are listed with tests in [assurance/internal-review.md](assurance/internal-review.md).

### 2026-12-01: writes followed links inside a scanned project

Found by the maintainer's review; no external report. In 0.12.0 and earlier, report files, `--out` and `baseline --out`, `fix --apply` and `adapters install` could write through a symlink or junction committed to the scanned project, overwriting files the user can write. Confirmed on 0.12.0 with a linked `vigilsutra-report` folder. Fixed in 0.13.0. Until you upgrade, scan untrusted projects with `--no-report` and without `--out`, `fix --apply` or `adapters install`.

## Independent reviews

None yet. See [assurance/REVIEW-REQUEST.md](assurance/REVIEW-REQUEST.md).

## Response targets

| Step | Target |
|---|---|
| Acknowledge a private report | 7 days |
| Confirm or reject | 14 days |
| Fix or mitigation for a confirmed issue | best effort, usually within 30 days |
| Public advisory after the fix ships | with credit to the reporter unless they ask otherwise |

This is a volunteer project; targets are goals, not guarantees. Whether they are met will be visible here.
