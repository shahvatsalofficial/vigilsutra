# Contributing to VigilSutra AI

Thanks for helping. Contributors are credited in git history and release notes.

## Setup

```bash
git clone https://github.com/shahvatsalofficial/vigilsutra.git
cd vigilsutra
npm install
npm test          # builds, then runs all tests
npm run audit:self
```

## Ground rules

1. **Evidence first.** A rule is merged only with a vulnerable fixture it flags and a clean fixture it does not. Add both to the table in `test/vigilsutra.test.mjs`.
2. **No fake certainty.** Pattern-only rules are `potential`. Use `confirmed` only when the match itself is conclusive.
3. **No secrets in the repo.** Build secret-shaped test strings at runtime (string concatenation). Never commit real credentials, even revoked ones.
4. **Stay offline.** No network, telemetry, or subprocess APIs in `src/` (a test enforces this). No new runtime dependencies without discussion.
5. **Redaction.** Anything that can contain a secret must go through the redaction path.
6. **Honest docs.** Update the README feature matrix, `docs/rules.md` and `CHANGELOG.md`. Mark unverified things as planned.

See [docs/rule-authoring.md](docs/rule-authoring.md) for writing a rule.

## Command-line checklist

For every new flag or command:

- it appears in `--help`, `site/pages/08-cli.md` and the examples of `help <command>`;
- a mistake gives a message that names the problem and what to do, with a test;
- exit codes keep their meaning: 0, 1 findings, 2 usage, 3 incomplete, 4 internal;
- output stays clean in pipes: no colour or progress without a terminal;
- the man page is regenerated: `node docs/gen-man.mjs > docs/vigilsutra.1`.

## Coding standard

Write TypeScript. `tsconfig.json` has `strict` on. Match the style of the file you edit. Do not add a runtime dependency. Acceptable contributions follow the ground rules above and [docs/rule-authoring.md](docs/rule-authoring.md).

The check is automatic. GitHub Actions runs `npm test` on every pull request. That compiles with the strict TypeScript config and fails the pull request when a type check or a test fails.

## Pull requests

Keep changes focused, describe the behaviour change and list tests you ran. By contributing you agree your work is licensed under Apache-2.0.

Add `Signed-off-by: Your Name <you@example.com>` to each commit. That line is the Developer Certificate of Origin: you wrote the change, or you have the right to submit it under the project license.

A change is ready to merge when a person other than the author has approved it. A second login of the same person does not count. The commits already on `main` were not approved that way.

## Your first pull request

1. `git clone`, `npm ci`, `npm test`.
2. Pick an issue labelled `good-first-issue`, or a false positive you have seen.
3. For a rule change, add a made-up unsafe case and a safe case in `test/vigilsutra.test.mjs`.
4. Run `npm test` and `npm run audit:self`, then open the pull request.
