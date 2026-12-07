/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { ALL_RULES, RULES_VERSION, maturityOf, referencesOf } from "../dist/rules/index.js";
const o = [`# Rules (version ${RULES_VERSION})`, "", "Generated from the rule definitions by `node docs/gen-rules.mjs > docs/rules.md`. CWE ids are orientation only; no standards control mapping is asserted (mapping unverified).", "", "| ID | Title | Severity | Confidence | Status | Maturity | Specialist | CWE |", "|---|---|---|---|---|---|---|---|"];
for (const r of ALL_RULES) o.push(`| ${r.id} | ${r.title.split("|").join("\\|")} | ${r.severity} | ${r.confidence} | ${r.status} | ${maturityOf(r)} | ${r.agent} | ${(r.cwe ?? []).join(", ")} |`);
o.push("", "## Details", "");
for (const r of ALL_RULES) o.push(`### ${r.id}: ${r.title}`, "", r.description, "", `- **Fix:** ${r.remediation}`, `- **Verify:** ${r.verification}`, `- **False positives:** ${r.falsePositives}`, `- **Maturity:** ${maturityOf(r)}`, ...referencesOf(r).map((u) => `- **Reference:** ${u}`), "");
process.stdout.write(o.join("\n"));
