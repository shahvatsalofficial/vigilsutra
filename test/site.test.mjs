/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const run = (...args) => spawnSync(process.execPath, args, { cwd: root, encoding: "utf8" });

test("docs site builds and every local link and anchor resolves", () => {
  const build = run("site/build.mjs");
  assert.equal(build.status, 0, build.stderr);
  const check = run("site/check.mjs", "site/dist");
  assert.equal(check.status, 0, check.stdout + check.stderr);
  for (const f of ["index.html", "scenarios.html", "evidence.html", "search.json", "sitemap.xml"]) {
    assert.ok(existsSync(join(root, "site/dist", f)), `${f} missing`);
  }
});

test("docs site defaults to the light theme and keeps Google tags consent-gated", () => {
  const css = readFileSync(join(root, "site/assets/style.css"), "utf8");
  assert.ok(!/prefers-color-scheme/.test(css), "dark mode must be opt-in");
  assert.match(css, /Mobile-first/, "docs CSS must stay mobile-first");
  assert.match(css, /@media\(min-width:900px\)/, "desktop layout must enhance from mobile base");
  const html = readFileSync(join(root, "site/dist/index.html"), "utf8");
  assert.ok(!/(src|href)="https?:\/\/(?!github\.com|www\.npmjs\.com|shahvatsalofficial\.github\.io)/.test(html), "unexpected remote asset");
  assert.match(html, /id="consent"/, "consent banner missing");
  assert.match(html, /We use cookies/, "consent title missing");
  assert.match(html, /Nothing is stored or sent until you Accept/, "consent plain-language copy missing");
  assert.doesNotMatch(html, /src="https:\/\/www\.googletagmanager\.com/, "GTM/GA must not load before consent");
  assert.doesNotMatch(html, /id="consent"[\s\S]*GTM-N3DMJQ2R/, "banner must not dump the GTM id");
  const faq = readFileSync(join(root, "site/dist/faq.html"), "utf8");
  assert.match(faq, /id="faq-filter"/, "FAQ filter missing");
  assert.match(faq, /data-faq-group/, "FAQ groups missing");
  assert.match(faq, /class="q-body"/, "FAQ answer body missing");
  const privacy = readFileSync(join(root, "site/pages/11-security-privacy.md"), "utf8");
  assert.match(privacy, /GTM-N3DMJQ2R/);
  assert.match(privacy, /G-5QPK77L9B6/);
  const js = readFileSync(join(root, "site/assets/site.js"), "utf8");
  assert.match(js, /GTM-N3DMJQ2R/);
  assert.match(js, /G-5QPK77L9B6/);
  assert.match(js, /vs-docs-analytics/);
  assert.match(js, /loadAnalytics/);
  assert.match(js, /faq-filter/, "FAQ filter script missing");
});
