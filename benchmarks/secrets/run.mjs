/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Runs VigilSutra, and every other secret scanner found on this machine, over the synthetic corpus and
// reports precision, recall and run time. Offline: no scanner is downloaded or updated here, and none is
// given a network address. A scanner that is not installed is listed as "not run".
//
//   node benchmarks/secrets/run.mjs [--out results.json] [--markdown docs/benchmark-secrets.md] [--seed 1] [--date YYYY-MM-DD]
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { buildCorpus } from "./corpus.mjs";

/* ---------- scoring ---------- */

/** Which of the corpus files each tool flagged, as a set of base file names. */
const base = (p) => String(p).replace(/\\/g, "/").split("/").pop();

export function parseGitleaks(json) {
  const list = JSON.parse(json || "[]");
  return new Set((Array.isArray(list) ? list : []).map((f) => base(f.File ?? f.file)));
}

export function parseTrufflehog(ndjson) {
  const out = new Set();
  for (const line of String(ndjson).split(/\r?\n/)) {
    if (!line.startsWith("{")) continue;
    try {
      const f = JSON.parse(line)?.SourceMetadata?.Data?.Filesystem?.file;
      if (f) out.add(base(f));
    } catch {
      /* a log line, not a finding */
    }
  }
  return out;
}

export function parseDetectSecrets(json) {
  const results = JSON.parse(json || "{}").results ?? {};
  return new Set(Object.keys(results).filter((k) => results[k]?.length).map(base));
}

/** Kingfisher JSON or JSONL. Only file paths are kept. */
export function parseKingfisher(text) {
  const out = new Set();
  const add = (value) => {
    if (typeof value === "string" && value.length > 0 && value.length < 4096) out.add(base(value));
  };
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    add(node.path ?? node.file ?? node.file_path ?? node.filename);
    const loc = node.location;
    if (loc && typeof loc === "object") add(loc.path ?? loc.file ?? loc.file_path);
    if (node.finding) walk(node.finding);
    if (node.findings) walk(node.findings);
  };
  const raw = String(text ?? "").trim();
  if (!raw) return out;
  if (raw.startsWith("{") || raw.startsWith("[")) {
    try {
      walk(JSON.parse(raw));
      return out;
    } catch {
      /* fall through to JSON lines */
    }
  }
  for (const line of raw.split(/\r?\n/)) {
    if (!line.startsWith("{")) continue;
    try { walk(JSON.parse(line)); } catch { /* a log line */ }
  }
  return out;
}

export function parseVigilSutra(json) {
  return new Set((JSON.parse(json).findings ?? []).filter((f) => f.category === "secrets").map((f) => base(f.path)));
}

export function score(samples, flagged) {
  let tp = 0, fp = 0, fn = 0, tn = 0;
  const missed = new Set();
  const falseAlarms = new Set();
  for (const s of samples) {
    const hit = flagged.has(s.file);
    if (s.secret && hit) tp++;
    else if (s.secret) {
      fn++;
      missed.add(s.kind);
    } else if (hit) {
      fp++;
      falseAlarms.add(s.kind);
    } else tn++;
  }
  const precision = tp + fp ? tp / (tp + fp) : 1;
  const recall = tp + fn ? tp / (tp + fn) : 1;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  const r = (x) => Math.round(x * 1000) / 1000;
  return { tp, fp, fn, tn, precision: r(precision), recall: r(recall), f1: r(f1), missedKinds: [...missed].sort(), falseAlarmKinds: [...falseAlarms].sort() };
}

/* ---------- running the tools ---------- */

const run = (cmd, args, opts = {}) => spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, timeout: 10 * 60 * 1000, ...opts });
const exists = (cmd, probe = ["--version"]) => {
  const r = run(cmd, probe);
  return r.error === undefined && r.status === 0 ? (r.stdout || r.stderr).trim().split("\n")[0] : null;
};

export function tools(dir, out) {
  return [
    {
      name: "VigilSutra",
      version: () => JSON.parse(readFileSync("package.json", "utf8")).version,
      run: () => parseVigilSutra(run(process.execPath, [resolve("dist/cli.js"), "audit", dir, "--format", "json", "--no-report", "--no-history", "--no-advisories", "--no-policy"]).stdout)
    },
    {
      name: "Gitleaks",
      version: () => exists("gitleaks", ["version"]),
      run: () => {
        const report = join(out, "gitleaks.json");
        run("gitleaks", ["dir", dir, "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", report]);
        return parseGitleaks(readFileSync(report, "utf8"));
      }
    },
    {
      name: "TruffleHog",
      version: () => exists("trufflehog"),
      run: () => parseTrufflehog(run("trufflehog", ["filesystem", dir, "--json", "--no-update", "--no-verification"]).stdout)
    },
    {
      name: "detect-secrets",
      version: () => exists("detect-secrets"),
      run: () => parseDetectSecrets(run("detect-secrets", ["scan", "--all-files", dir]).stdout)
    },
    {
      name: "Kingfisher",
      version: () => exists("kingfisher", ["--version", "--no-update-check"]),
      run: () => {
        const report = join(out, "kingfisher.json");
        // --no-validate and --no-update-check keep the run offline. --git-history none reads the files only.
        const r = run("kingfisher", ["scan", dir, "--no-validate", "--no-update-check", "--git-history", "none", "--format", "json", "--output", report, "--quiet", "--redact"]);
        if (r.error) throw r.error;
        return parseKingfisher(readFileSync(report, "utf8"));
      }
    }
  ];
}

export function benchmark({ seed = 1, perKind = 3, date } = {}) {
  const samples = buildCorpus(seed, perKind);
  const work = mkdtempSync(join(tmpdir(), "vs-secrets-bench-"));
  const corpus = join(work, "corpus");
  mkdirSync(corpus);
  for (const s of samples) writeFileSync(join(corpus, s.file), s.text);
  const rows = [];
  try {
    for (const tool of tools(corpus, work)) {
      const version = tool.version();
      if (!version) {
        rows.push({ tool: tool.name, status: "not run: not installed on this machine" });
        continue;
      }
      const started = performance.now();
      let flagged;
      try {
        flagged = tool.run();
      } catch (e) {
        rows.push({ tool: tool.name, version, status: `failed: ${String(e.message).slice(0, 100)}` });
        continue;
      }
      rows.push({ tool: tool.name, version, status: "ok", ms: Math.round(performance.now() - started), ...score(samples, flagged) });
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  return {
    date: date ?? new Date().toISOString().slice(0, 10),
    corpus: { seed, files: samples.length, secrets: samples.filter((s) => s.secret).length,
    kinds: new Set(samples.filter((s) => s.secret).map((s) => s.kind)).size, lookAlikes: samples.filter((s) => !s.secret).length },
    rows
  };
}

export function markdown(result) {
  const pct = (x) => `${(x * 100).toFixed(1)} %`;
  const done = result.rows.filter((r) => r.status === "ok");
  return [
    `# Secret detection benchmark`,
    "",
    `Run on ${result.date}. Corpus: ${result.corpus.files} small files (seed ${result.corpus.seed}), ${result.corpus.secrets} with a made-up credential in the documented shape of ${result.corpus.kinds} kinds of real ones and ${result.corpus.lookAlikes} look-alikes that are not secrets (placeholders, hashes, ids, references to a secret store).`,
    "",
    "| Tool | Version | Recall | Precision | F1 | Found | Missed | False alarms | Time |",
    "|---|---|---|---|---|---|---|---|---|",
    ...done.map((r) => `| ${r.tool} | ${r.version} | ${pct(r.recall)} | ${pct(r.precision)} | ${pct(r.f1)} | ${r.tp} | ${r.fn} | ${r.fp} | ${r.ms} ms |`),
    "",
    ...result.rows.filter((r) => r.status !== "ok").map((r) => `- ${r.tool}: ${r.status}`),
    "",
    ...done.flatMap((r) => [`**${r.tool}** missed: ${r.missedKinds.join(", ") || "nothing"}. False alarms on: ${r.falseAlarmKinds.join(", ") || "nothing"}.`, ""]),
    "## How to read this",
    "",
    "- The unit is a file: a secret file counts as found when the tool reports anything in it, and a look-alike file counts as a false alarm when the tool reports anything in it.",
    "- The credentials are synthetic. Real code has other shapes, other contexts and entropy-only secrets, so this measures one narrow thing, not overall quality. Other tools may be tuned for what this corpus does not contain.",
    "- Tools were run with their default rules and without network verification. A score of zero means that tool's report listed no file. Scanners that are not installed where this was run are not in the table.",
    "- Re-run it: `node benchmarks/secrets/run.mjs` (VigilSutra always; Gitleaks, TruffleHog, detect-secrets and Kingfisher when they are on PATH). Kingfisher is run with `--no-validate` and `--no-update-check`.",
    ""
  ].join("\n");
}

/* ---------- command line ---------- */

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const args = process.argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(`--${name}`);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const result = benchmark({ seed: Number(opt("seed") ?? 1), date: opt("date") });
  const out = opt("out");
  if (out) writeFileSync(out, JSON.stringify(result, null, 2) + "\n");
  const md = opt("markdown");
  if (md) writeFileSync(md, markdown(result));
  process.stdout.write(markdown(result));
}
