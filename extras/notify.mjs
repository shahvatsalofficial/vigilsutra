/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Counts only. Excerpts, paths and secret values are not included. */
export function bodyOf(report) {
  const bySeverity = report && report.summary && report.summary.bySeverity ? report.summary.bySeverity : {};
  return JSON.stringify({ findings: Array.isArray(report?.findings) ? report.findings.length : 0, bySeverity });
}

/** POST the counts to an https URL. The response body is not read back into the error. */
export async function send(url, report) {
  if (!/^https:\/\//i.test(url)) throw new Error("notify URL must start with https");
  const res = await fetch(url, { method: "POST", redirect: "error", headers: { "content-type": "application/json" }, body: bodyOf(report) });
  if (!res.ok) throw new Error(`notify failed with status ${res.status}`);
}
