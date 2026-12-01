---
trigger: always_on
description: Update the gitignored steering knowledge base after any VigilSutra change
---

Read `steering/README.md`, `steering/product.md`, and `steering/handoff.md` before changing this repository. That folder is the knowledge base. Chat summaries that stop at 0.4.0 are stale. The git log wins when the folder is older.

After any change to code, docs, tests, or release state, update the steering file the change touches and add one session-log line to `steering/handoff.md`. Record what shipped, what was verified, and what is still not done. Do not claim recall, an independent review, or a fresh coverage run unless you measured it in this change.

`steering/` is gitignored. Do not `git add` it, force-add it, or put it in a commit. Do not copy the knowledge base into ClickUp.

Do not push, publish, or open a pull request unless the maintainer asks. Do not stage the existing `CLAUDE.md` graphify section or `.claude/` unless that is the change the maintainer asked to commit. Generated HTML reports must not contain `http://` or `https://`.
