/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Score expected file:line findings against a scan. No network and no clone. */

const AI = /assistant|\bai\b|claude|maintainer/i;

export function matchKey(row) {
  return `${row.repo}|${row.path}|${row.line}|${row.ruleId}`;
}

export function labelSource(doc) {
  const who = typeof doc?.labelledBy === "string" ? doc.labelledBy.trim() : "";
  if (!who) return { independentHuman: false, reason: "labelledBy is empty" };
  if (AI.test(who)) return { independentHuman: false, reason: "labelledBy names an assistant or the maintainer" };
  return { independentHuman: true, reason: who };
}

export function scoreFindings(expected, actual, { closed = false } = {}) {
  const exp = new Set(expected.map(matchKey));
  const act = new Set(actual.map(matchKey));
  const byRule = new Map();
  const touch = (rule) => {
    if (!byRule.has(rule)) byRule.set(rule, { ruleId: rule, tp: 0, fn: 0, fp: 0 });
    return byRule.get(rule);
  };
  for (const row of expected) {
    const bucket = touch(row.ruleId);
    if (act.has(matchKey(row))) bucket.tp += 1;
    else bucket.fn += 1;
  }
  if (closed) {
    for (const row of actual) {
      if (!exp.has(matchKey(row))) touch(row.ruleId).fp += 1;
    }
  }
  return [...byRule.values()].sort((a, b) => a.ruleId.localeCompare(b.ruleId)).map((row) => ({
    ...row,
    recall: row.tp + row.fn === 0 ? 1 : row.tp / (row.tp + row.fn),
    precision: closed ? (row.tp + row.fp === 0 ? 1 : row.tp / (row.tp + row.fp)) : null
  }));
}
