/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Writes the page from what a scan itself declares: node docs/gen-limits.mjs > docs/limits.md
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { audit } from "../dist/engine.js";
import { ALL_RULES, RULES_VERSION, maturityOf } from "../dist/rules/index.js";

const result = audit({ root: mkdtempSync(join(tmpdir(), "vs-limits-")), history: false, advisories: false, ignoreProjectPolicy: true });
const beta = ALL_RULES.filter((r) => maturityOf(r) === "beta").length;
process.stdout.write(
  [
    "# What VigilSutra does not detect",
    "",
    "Generated from the scanner by `node docs/gen-limits.mjs > docs/limits.md`. A report with no findings is not proof that a project is secure.",
    "",
    "## Not assessed",
    "",
    // The sample scan turned these two off to stay fast; a normal scan covers them.
    ...result.notAssessed.filter((x) => !/^(git history|vulnerability advisories)$/.test(x)).map((x) => `- ${x}`),
    "",
    "## Assessed, within the limits below",
    "",
    ...result.categoriesAssessed.map((x) => `- ${x}`),
    "- git history and the bundled advisory snapshot, unless you turn them off",
    "",
    "## How far the checks go",
    "",
    `- ${ALL_RULES.length} rules (version ${RULES_VERSION}), of which ${beta} are beta: they were tried mostly on test cases.`,
    "- Rules match text patterns. Code is not executed, and data flow is followed only for some JavaScript and Python request values.",
    "- A secret finding shows that a value has the format of a credential. No credential is tested.",
    "- Advisory matching compares versions with a bundled snapshot. Newer advisories are missing, and reachability is not checked.",
    "- Binary files, files over the size limit and ignored paths are not read.",
    "- Recall on real projects has not been measured by someone other than the maintainer.",
    ""
  ].join("\n")
);
