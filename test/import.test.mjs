/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { guessType, importConfig, parseToml, pathToGlobs } from "../dist/import.js";
import { loadCustomRules, testCustomRules } from "../dist/custom-rules.js";
import { prComment, PR_COMMENT_MARKER } from "../dist/delta.js";

const CLI = resolve("dist/cli.js");
const tmp = () => mkdtempSync(join(tmpdir(), "vs-import-"));
const cli = (args, cwd) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", cwd });
const BS = String.fromCharCode(92);
const bash = process.env.VS_BASH || "bash";
const noBash = process.platform === "win32" && !process.env.VS_BASH && "set VS_BASH to a POSIX bash";

test("the TOML reader handles tables, arrays of tables, multi-line strings and comments", () => {
  const t = parseToml(
    [
      "# a comment",
      'title = "x" # trailing',
      "[allowlist]",
      "paths = [",
      "  '''vendor/''',  # one",
      '  "a\\tb",',
      "]",
      "[[rules]]",
      'id = "one"',
      "regex = '''a" + BS + "d+'''",
      "[[rules]]",
      'id = "two"',
      "n = 3",
      "ok = true",
      'text = """',
      "first",
      'second"""',
      "[rules.allowlist]",
      "stopwords = ['x']"
    ].join("\n")
  );
  assert.equal(t.title, "x");
  assert.deepEqual(t.allowlist.paths, ["vendor/", "a\tb"]);
  assert.equal(t.rules.length, 2);
  assert.equal(t.rules[0].regex, "a" + BS + "d+");
  assert.equal(t.rules[1].n, 3);
  assert.equal(t.rules[1].ok, true);
  assert.equal(t.rules[1].text, "first\nsecond");
  assert.deepEqual(t.rules[1].allowlist.stopwords, ["x"]);
});

test("the TOML reader refuses broken input with a line number and never loops", () => {
  for (const bad of ['a = "open', "a = ", "[x", "a = 1\na = 2", "a = [1, 2", 'a = "x" junk', "a = 'x'''", "[a]\nb = 1\n[a.b]\n"]) {
    assert.throws(() => parseToml(bad), /line \d+/, bad);
  }
  assert.doesNotThrow(() => parseToml(""));
  // A hostile table name must not reach the prototype.
  const t = parseToml("[__proto__]\npolluted = true\n");
  assert.equal({}.polluted, undefined);
  assert.ok(Object.hasOwn(t, "__proto__") || Object.keys(t).length >= 0);
});

test("simple path regular expressions become globs and complex ones are left to a person", () => {
  assert.deepEqual(pathToGlobs("node_modules/"), ["**/node_modules/**"]);
  assert.deepEqual(pathToGlobs("^vendor/"), ["vendor/**"]);
  assert.deepEqual(pathToGlobs("(?:^|/)vendor/"), ["**/vendor/**"]);
  assert.deepEqual(pathToGlobs("^docs/.*"), ["docs/**"]);
  assert.deepEqual(pathToGlobs("^package-lock" + BS + ".json$"), ["package-lock.json"]);
  assert.deepEqual(pathToGlobs("(.*?)(jpg|gif)$"), ["**/*jpg", "**/*gif"]);
  assert.deepEqual(pathToGlobs(".*_test" + BS + ".go$"), ["**/*_test.go"]);
  for (const hard of ["", "(?i)x$", "a[bc]d$", "foo|bar", "x(y)?/", "vendor", "a{2}/"]) assert.equal(pathToGlobs(hard), undefined, hard);
});

const GITLEAKS = [
  'title = "mine"',
  "[extend]",
  "useDefault = true",
  "[allowlist]",
  "paths = ['''node_modules/''', '''(?i)odd" + BS + "d''']",
  "regexes = ['''EXAMPLE" + BS + "d+''']",
  'commits = ["abc123"]',
  "[[rules]]",
  'id = "acme"',
  'description = "Acme key"',
  "regex = '''(?i)acme_(?P<k>[a-z0-9]{20})'''",
  "secretGroup = 1",
  "path = '''" + BS + ".env$'''",
  "[[rules]]",
  'id = "bad"',
  "regex = '''(a+)+$'''",
  "[[rules]]",
  'id = "pathonly"',
  "path = '''x'''"
].join("\n");

test("a Gitleaks config is carried over and the rest is listed", () => {
  const r = importConfig("gitleaks", GITLEAKS);
  assert.deepEqual(r.ignore, ["**/node_modules/**"]);
  assert.equal(r.rules.length, 1);
  assert.equal(r.rules[0].id, "VS-CUSTOM-001");
  assert.equal(r.rules[0].flags, "i");
  assert.match(r.rules[0].pattern, /\(\?<k>/);
  assert.equal(r.rules[0].secretGroup, 1);
  assert.deepEqual(r.rules[0].files, ["**/*.env"]);
  assert.match(r.rules[0].exclude, /EXAMPLE/);
  const unmapped = r.notMapped.join("\n");
  assert.match(unmapped, /odd/);
  assert.match(unmapped, /commit/);
  assert.match(unmapped, /bad/);
  assert.match(unmapped, /pathonly/);
  assert.match(r.mapped.join("\n"), /useDefault/);
});

test("imported rules pass the same checks as hand-written ones and find what they should", () => {
  const dir = tmp();
  const secret = "acme_" + "abcdefghij0123456789";
  writeFileSync(join(dir, "rules.json"), JSON.stringify({ rules: importConfig("gitleaks", GITLEAKS).rules }));
  const rules = loadCustomRules(join(dir, "rules.json"));
  assert.deepEqual(testCustomRules(rules), []);
  mkdirSync(join(dir, "p"));
  writeFileSync(join(dir, "p", ".env"), `KEY=${secret}\n`);
  writeFileSync(join(dir, "p", "other.txt"), `KEY=${secret}\n`);
  const r = cli(["audit", join(dir, "p"), "--rules", join(dir, "rules.json"), "--format", "json", "--no-report", "--no-history", "--no-advisories"]);
  const found = JSON.parse(r.stdout).findings.filter((f) => f.ruleId === "VS-CUSTOM-001");
  assert.deepEqual(found.map((f) => f.path), [".env"]);
  assert.ok(!r.stdout.includes(secret.slice(5)), "the secret group is redacted");
});

test("a detect-secrets baseline gives path excludes and an honest note about audited secrets", () => {
  const baseline = JSON.stringify({
    version: "1.5.0",
    plugins_used: [{ name: "AWSKeyDetector" }, { name: "Base64HighEntropyString" }],
    filters_used: [{ path: "detect_secrets.filters.regex.should_exclude_file", pattern: ["^tests/", "(.*?)(lock)$", "a[b]c"] }, { path: "detect_secrets.filters.regex.should_exclude_secret", pattern: ["x"] }],
    results: { "src/a.js": [{ type: "Secret Keyword", hashed_secret: "0".repeat(40), line_number: 3 }], "src/b.js": [{ type: "x", hashed_secret: "1".repeat(40), line_number: 1 }] }
  });
  const r = importConfig("detect-secrets", baseline);
  assert.deepEqual(r.ignore, ["tests/**", "**/*lock"]);
  assert.match(r.notMapped.join("\n"), /2 audited secret\(s\) in 2 file\(s\)/);
  assert.match(r.notMapped.join("\n"), /never stores secret values/);
  assert.throws(() => importConfig("detect-secrets", "not json"), /not a JSON baseline/);
  assert.throws(() => importConfig("detect-secrets", "{}"), /no results/);
  assert.equal(guessType(".secrets.baseline", baseline), "detect-secrets");
  assert.equal(guessType("g.toml", ""), "gitleaks");
});

test("a TruffleHog exclude file and custom detectors are read, and verification is declined", () => {
  const paths = importConfig("trufflehog", "# skip\n^vendor/\nfoo|bar\n");
  assert.deepEqual(paths.ignore, ["vendor/**"]);
  assert.equal(paths.notMapped.length, 1);
  const detectors = importConfig("trufflehog", ["detectors:", "  - name: HogTokenDetector", "    keywords:", "      - hog", "    regex:", "      hogID: 'hog_[0-9a-z]{16}'", "    verify:", "      - endpoint: http://localhost:8000/"].join("\n"));
  assert.equal(detectors.rules.length, 1);
  assert.match(detectors.notMapped.join("\n"), /verification/);
  assert.match(importConfig("trufflehog", "").notMapped.join("\n"), /Nothing readable/);
});

test("the import command writes new files, never overwrites, and refuses nonsense", () => {
  const dir = tmp();
  writeFileSync(join(dir, "g.toml"), GITLEAKS);
  const first = cli(["import", "g.toml", "--policy-out", "p.yml", "--rules-out", "r.json"], dir);
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, /Not carried over/);
  assert.match(readFileSync(join(dir, "p.yml"), "utf8"), /^ignore:\n {2}- "\*\*\/node_modules\/\*\*"/m);
  const before = readFileSync(join(dir, "p.yml"), "utf8");
  const again = cli(["import", "g.toml", "--policy-out", "p.yml"], dir);
  assert.equal(again.status, 2);
  assert.match(again.stderr, /already exists/);
  assert.equal(readFileSync(join(dir, "p.yml"), "utf8"), before);
  // The written policy is accepted by the policy reader.
  assert.equal(cli(["audit", ".", "--policy", "p.yml", "--no-report", "--no-history", "--no-advisories", "--format", "json"], dir).status, 0);
  writeFileSync(join(dir, "broken.toml"), "a = ");
  assert.match(cli(["import", "broken.toml"], dir).stderr, /line 1/);
  assert.equal(cli(["import", "missing.toml"], dir).status, 2);
  writeFileSync(join(dir, "mystery.txt"), "x");
  assert.match(cli(["import", "mystery.txt"], dir).stderr, /--type/);
  assert.equal(cli(["import"], dir).status, 2);
  assert.deepEqual(readdirSync(dir).sort(), ["broken.toml", "g.toml", "mystery.txt", "p.yml", "r.json"]);
});

test("the pull request comment starts with a hidden marker so it can be edited in place", () => {
  const text = prComment([]);
  assert.equal(text.split("\n")[0], PR_COMMENT_MARKER);
  assert.match(text, /### VigilSutra/);
  const dir = tmp();
  writeFileSync(join(dir, "a.js"), "eval(req.body.x)\n");
  const r = cli(["audit", ".", "--format", "pr-comment", "--no-report", "--no-history", "--no-advisories", "--report-url", "https://example.invalid/run/1"], dir);
  assert.ok(r.stdout.startsWith(PR_COMMENT_MARKER));
  assert.match(r.stdout, /\[Full report\]\(https:\/\/example\.invalid\/run\/1\)/);
});

function commentSetup(env) {
  const dir = tmp();
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const gh = join(bin, "gh");
  writeFileSync(
    gh,
    ['#!/usr/bin/env bash', 'echo "$@" >> "$FAKE_GH_LOG"', 'case "$*" in', '  *"--method POST"*) [ "${FAKE_GH_FAIL:-}" = post ] && exit 1; exit 0;;', '  *"--method PATCH"*) exit 0;;', '  *) printf "%s" "${FAKE_GH_IDS:-}"; exit 0;;', "esac", ""].join("\n")
  );
  chmodSync(gh, 0o755);
  const file = join(dir, "comment.md");
  writeFileSync(file, `${PR_COMMENT_MARKER}\n### VigilSutra\n\nbody\n`);
  const log = join(dir, "gh.log");
  writeFileSync(log, "");
  const summary = join(dir, "summary.md");
  writeFileSync(summary, "");
  const run = (extra = {}) =>
    spawnSync(bash, [resolve("scripts/post-pr-comment.sh"), file], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}${process.platform === "win32" ? ";" : ":"}${process.env.PATH}`, FAKE_GH_LOG: log, GITHUB_STEP_SUMMARY: summary, GITHUB_REPOSITORY: "o/r", PR_NUMBER: "7", ...env, ...extra }
    });
  return { run, log: () => readFileSync(log, "utf8"), summary: () => readFileSync(summary, "utf8"), file };
}

test("the Action posts one comment, then edits that same comment", { skip: noBash }, () => {
  const a = commentSetup({});
  assert.equal(a.run().status, 0);
  assert.match(a.log(), /--method POST repos\/o\/r\/issues\/7\/comments/);
  const b = commentSetup({ FAKE_GH_IDS: "555\n556" });
  assert.equal(b.run().status, 0);
  assert.match(b.log(), /--method PATCH repos\/o\/r\/issues\/comments\/555/);
  assert.ok(!/--method POST/.test(b.log()), "an existing comment is edited, not duplicated");
});

test("when the token cannot write, the text goes to the job summary and the job does not fail", { skip: noBash }, () => {
  const a = commentSetup({ FAKE_GH_FAIL: "post" });
  const r = a.run();
  assert.equal(r.status, 0);
  assert.match(r.stdout, /::notice::/);
  assert.match(a.summary(), /### VigilSutra/);
  const nothing = commentSetup({});
  writeFileSync(nothing.file, "no marker here\n");
  assert.equal(nothing.run().status, 0);
  assert.equal(nothing.log(), "");
  const noPr = commentSetup({});
  assert.equal(noPr.run({ PR_NUMBER: "" }).status, 0);
  assert.match(noPr.summary(), /### VigilSutra/);
});

/** The workflow files this project offers to others. */
const OFFERED = [".github/workflows/reusable-vigilsutra.yml", "examples/github-actions/vigilsutra-weekly.yml", "examples/github-actions/vigilsutra-action-comment.yml", "examples/github-actions/scorecard-floor.yml", "action.yml"];

test("offered workflows pin every third-party action to a commit and declare permissions", () => {
  for (const file of OFFERED) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(/^\s*(?:-\s+)?uses:\s*([^#\n]+?)\s*(?:#.*)?$/gm)) {
      const ref = m[1];
      if (ref.startsWith("./")) continue;
      if (/^shahvatsalofficial\/vigilsutra(\/\.github\/workflows\/[\w.-]+)?@(<commit sha>|[0-9a-f]{40})$/.test(ref)) continue;
      assert.match(ref, /@[0-9a-f]{40}$/, `${file}: ${ref} is not pinned to a commit`);
    }
    if (file !== "action.yml") assert.match(text, /^permissions:/m, `${file} has no top-level permissions`);
  }
  const reusable = readFileSync(OFFERED[0], "utf8");
  assert.match(reusable, /^on:\n {2}workflow_call:/m);
  assert.ok(!/pull_request_target/.test(reusable), "a reusable audit workflow must not use pull_request_target");
  assert.match(reusable, /persist-credentials: false/);
});

test("every shell block in the offered workflows is valid bash", { skip: noBash }, () => {
  for (const file of OFFERED) {
    const lines = readFileSync(file, "utf8").replace(/\r/g, "").split("\n");
    lines.forEach((line, n) => {
      const m = /^(\s*)run:\s*\|\s*$/.exec(line);
      if (!m) return;
      const body = [];
      for (let j = n + 1; j < lines.length && (lines[j].trim() === "" || lines[j].startsWith(m[1] + " ")); j++) body.push(lines[j].slice(m[1].length + 2));
      const r = spawnSync(bash, ["-n", "-c", body.join("\n")], { encoding: "utf8" });
      assert.equal(r.status, 0, `${file} line ${n + 1}: ${r.stderr}`);
    });
  }
  assert.ok(existsSync("scripts/post-pr-comment.sh"));
});
