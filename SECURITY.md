# Security Policy

## Reporting a vulnerability

Please report vulnerabilities in VigilSutra privately through GitHub: **Security tab -> Report a vulnerability** at
<https://github.com/shahvatsalofficial/vigilsutra/security/advisories/new>.

Do not open a public issue for a security bug. Include the version (`vigilsutra --version`), a minimal reproduction, and the impact. Never include real secrets or personal data.

Expect an acknowledgement within 7 days and a confirm-or-reject within 14. This is a volunteer project and no fixed fix time is promised. Reports, fixes and independent reviews are recorded publicly in [docs/security-advisories.md](docs/security-advisories.md); want to review the code? See [docs/assurance/REVIEW-REQUEST.md](docs/assurance/REVIEW-REQUEST.md).

## Supported versions

| Version | Fixes |
| --- | --- |
| Latest `0.x` release | Yes |
| Older releases | No. Upgrade to the latest |

## Disclosure

Please keep a report private until a fixed release is out. The fix is then described in the changelog and in [docs/security-advisories.md](docs/security-advisories.md). A reporter who wants credit is named there. A reporter who does not is left unnamed.

## Scope

In scope: path traversal or symlink escape during scanning, secret leakage in any report format, report injection (HTML/Markdown/SARIF), unsafe file writes by `init` or `adapters`, any unexpected network or process execution.

Out of scope: findings that are false positives or false negatives of a rule (open a normal issue), and results from scanning systems you do not own.

## Safe use

VigilSutra is for auditing code and systems you are authorized to review.
