/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Rule } from "../types.js";
import { secretRules } from "./secrets.js";
import { infraRules } from "./infra.js";
import { codeRules } from "./code.js";
import { agentPrivacyRules, processRules } from "./agents-privacy.js";
import { supplyRules } from "./supply.js";
import { dataCloudRules } from "./data-cloud.js";

export const RULES_VERSION = "1.20.0";

export const ALL_RULES: Rule[] = [...secretRules, ...infraRules, ...dataCloudRules, ...codeRules, ...agentPrivacyRules, ...processRules, ...supplyRules];

export const CWE_NOTE = "CWE ids are orientation only, taken from the MITRE CWE list; no OWASP/NIST control mapping is asserted (mapping unverified).";

export type Maturity = "stable" | "beta";

/**
 * Rules added in 0.11.0 and tried mostly on test cases. A rule leaves this list once its results on real
 * projects have been reviewed. Maturity is information: it does not change what fails a gate.
 */
const BETA = /^VS-(?:SECRET-0(?:1[5-9]|2[0-7])|DB-00[3-7]|IAC-0(?:0[7-9]|1[0-3])|DOCKER-00[4-7]|AGENT-005|SUPPLY-00[56]|EOL-00[12]|EXT-001)$/;

export const maturityOf = (r: Rule): Maturity => (BETA.test(r.id) ? "beta" : "stable");

/** The weakness definitions a rule points to. */
export const referencesOf = (r: Rule): string[] => (r.cwe ?? []).map((c) => `https://cwe.mitre.org/data/definitions/${c.slice(4)}.html`);

export function findRule(id: string): Rule | undefined {
  return ALL_RULES.find((r) => r.id.toLowerCase() === id.toLowerCase());
}
