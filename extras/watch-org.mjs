/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The request that would be made. No network. */
export function plan(org) {
  if (!/^[A-Za-z0-9-]{1,80}$/.test(org)) throw new Error("organisation name must be letters, digits and hyphens");
  return `https://api.github.com/orgs/${encodeURIComponent(org)}/repos?per_page=100&type=public`;
}

/**
 * List public repository names. Needs GITHUB_TOKEN or GH_TOKEN.
 * Nothing is contacted when the token is missing.
 * @param {string} org
 * @returns {Promise<string[]>}
 */
export async function run(org) {
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (!token) throw new Error("watch-org needs GITHUB_TOKEN or GH_TOKEN in the environment. Nothing was contacted.");
  const res = await fetch(plan(org), {
    redirect: "error",
    headers: { authorization: `Bearer ${token}`, "user-agent": "vigilsutra", accept: "application/vnd.github+json" }
  });
  if (!res.ok) throw new Error(`GitHub returned status ${res.status}`);
  const repos = await res.json();
  if (!Array.isArray(repos)) throw new Error("GitHub did not return a repository list");
  return repos.map((r) => (r && typeof r.full_name === "string" ? r.full_name : "")).filter(Boolean).slice(0, 100);
}
