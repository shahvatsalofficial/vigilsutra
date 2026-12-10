/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { createHash } from "node:crypto";
import { codeCell } from "../delta.js";
import type { Finding, ScanResult, Severity } from "../types.js";

const SEV: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEV_LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

/** Text placed inside an inline code span must not contain backticks or line breaks (file names can). */
const mdCode = (s: string): string => s.replace(/[`\r\n]/g, "'");
const mdEsc = (s: string): string => s.replace(/[\\`*_{}[\]<>#|]/g, "\\$&");

export const htmlEsc = (s: string): string =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

/** One plain-language sentence a non-specialist can act on. */
export function plainSummary(r: ScanResult): string {
  const b = r.summary.bySeverity;
  if (r.summary.total === 0) return "No problems were found by the built-in checks. That is not proof the project is secure: some areas are not checked (see Scope and limits).";
  const urgent = b.critical + b.high;
  if (urgent > 0) return `Start with the ${urgent} critical and high item${urgent === 1 ? "" : "s"}. They are the most likely to cause real harm. The rest can be scheduled afterwards.`;
  if (b.medium > 0) return `No critical or high items. Review the ${b.medium} medium item${b.medium === 1 ? "" : "s"} next; low and info items are hardening and housekeeping.`;
  return "Only low-severity and informational items were found. Review them when convenient.";
}

const NEXT_STEPS = [
  "Fix critical and high items first. Each finding below has a **Fix** and a **Verify** step.",
  "Treat any exposed secret as compromised: rotate or revoke it at the provider before deleting it from the code.",
  "Items marked *potential* need a person to confirm; read **May be a false positive when** before acting.",
  "After fixing, re-run the audit, or run `vigilsutra verify --previous <results.json>` to see what is gone and what is new.",
  "To accept existing findings and fail only on new ones, create a baseline: `vigilsutra baseline --out .vigilsutra-baseline.json`."
];

const READING_GUIDE: [string, string][] = [
  ["Severity", "How bad it would be if the finding is real: critical, high, medium, low or info."],
  ["Confidence", "How reliable the check is: high, medium or low. Findings in test, example or vendored folders are marked low."],
  ["Status", "**confirmed**: the evidence alone is conclusive. **potential**: a pattern match that a person must confirm. **informational**: a note, not a defect."],
  ["Evidence", "The line that triggered the finding. Secret values are always replaced with [REDACTED]."]
];

function ordered(r: ScanResult): Finding[] {
  // Real project code first, then findings in test/example paths, within each severity group order is already stable.
  return [...r.findings].sort((a, b) => Number(!!a.pathContext) - Number(!!b.pathContext));
}

export function toMarkdown(r: ScanResult): string {
  const o: string[] = [];
  const sevCount = (s: Severity): number => r.summary.bySeverity[s];
  o.push(`# VigilSutra AI audit report: ${mdEsc(r.project.name)}`, "");
  o.push(`> Generated ${r.generatedAt} by vigilsutra ${r.tool.version} (rules ${r.tool.rulesVersion}). Offline, read-only scan. Secrets are redacted. Detected: ${r.project.detected.join(", ") || "none"}.`, "");

  o.push("## At a glance", "", `**${plainSummary(r)}**`, "");
  o.push("| Severity | Findings |", "|---|---|");
  for (const s of SEV) o.push(`| ${SEV_LABEL[s]} | ${sevCount(s)} |`);
  o.push(`| **Total** | **${r.summary.total}** |`, "");
  const confirmed = r.summary.byStatus["confirmed"] ?? 0;
  const potential = r.summary.byStatus["potential"] ?? 0;
  const inTests = r.findings.filter((f) => f.pathContext).length;
  o.push(`Confirmed by evidence: **${confirmed}**. Potential (needs a person to confirm): **${potential}**. In test, example or vendored paths: **${inTests}**.${r.summary.baselineSuppressed ? ` Hidden by baseline: ${r.summary.baselineSuppressed}.` : ""}`, "");

  const top = ordered(r).filter((f) => f.severity === "critical" || f.severity === "high").slice(0, 5);
  if (top.length) {
    o.push("## Top priorities", "");
    top.forEach((f, i) => o.push(`${i + 1}. **${f.ruleId}** ${mdEsc(f.title)}: \`${mdCode(f.path)}:${f.startLine}\` (${f.status}, ${f.severity})`));
    o.push("");
  }

  o.push("## How to read this report", "");
  for (const [k, v] of READING_GUIDE) o.push(`- **${k}.** ${v}`);
  o.push("");

  o.push("## All findings", "");
  if (!r.findings.length) o.push("No findings from the implemented rules. This is not proof of security.", "");
  else {
    o.push("| # | Severity | Rule | What | Where | Status |", "|---|---|---|---|---|---|");
    r.findings.forEach((f, i) => f.dependency || o.push(`| ${i + 1} | ${SEV_LABEL[f.severity]} | ${f.ruleId} | ${mdEsc(f.title)} | \`${mdCode(f.path)}:${f.startLine}\` | ${f.status}${f.pathContext ? ", test/example" : ""} |`));
    o.push("");
  }
  const packages = r.findings.filter((f) => f.dependency);
  if (packages.length) {
    o.push("## Dependencies", "", "| Severity | Package | Advisories | Fixed in | Use |", "|---|---|---|---|---|");
    for (const f of packages) {
      const d = f.dependency!;
      o.push(`| ${SEV_LABEL[f.severity]} | \`${mdCode(`${d.name}@${d.version}`)}\` | ${d.ids.length} | ${d.fixedIn ? mdEsc(d.fixedIn) : "no single fix"} | ${d.malicious ? "MALICIOUS, " : ""}${d.devOnly ? "development" : d.direct ? "direct" : "indirect or unknown"} |`);
    }
    o.push("");
  }

  o.push("## Details", "");
  let n = 0;
  for (const s of SEV) {
    const group = r.findings.filter((f) => f.severity === s);
    if (!group.length) continue;
    o.push(`### ${SEV_LABEL[s]} (${group.length})`, "");
    for (const f of group) {
      n++;
      o.push(`#### ${n}. ${f.ruleId}: ${mdEsc(f.title)}`, "");
      o.push(`- **Where:** \`${mdCode(f.path)}:${f.startLine}\``);
      o.push(`- **Severity** ${f.severity} | **Confidence** ${f.confidence} | **Status** ${f.status}${f.pathContext ? " | test, example or vendored path" : ""}`);
      o.push(`- **Evidence${f.redacted ? " (redacted)" : ""}:** \`${mdCode(f.excerpt)}\``);
      if (f.note) o.push(`- **Note:** ${mdEsc(f.note.replace(/[\r\n]+/g, " "))}`);
      o.push(`- **Fingerprint:** \`${f.fingerprint}\`${f.cwe.length ? ` | ${f.cwe.join(", ")} (orientation only)` : ""}`, "");
      o.push(`**Why it matters.** ${f.description}`, "", `**Fix.** ${f.remediation}`, "", `**Verify.** ${f.verification}`, "", `**May be a false positive when.** ${f.falsePositives}`, "");
    }
  }

  if (r.waived?.length) {
    o.push(`## Waived findings (${r.waived.length})`, "", "| Rule | Where | Accepted by | Until | Reason |", "|---|---|---|---|---|");
    for (const w of r.waived) o.push(`| ${w.ruleId} | ${codeCell(`${w.path}:${w.line}`)} | ${mdEsc(w.owner)} | ${w.until} | ${mdEsc(w.reason ?? "no reason given")} |`);
    o.push("");
  }
  o.push("## Next steps", "");
  NEXT_STEPS.forEach((t, i) => o.push(`${i + 1}. ${t}`));
  o.push("");
  o.push("## Scope and limits", "");
  o.push(`Scanned ${r.scope.filesScanned} files. Skipped: ${r.scope.skippedIgnored} ignored, ${r.scope.skippedSymlinks} symlinks (never followed), ${r.scope.skippedTooLarge} too large, ${r.scope.skippedBinary} binary.`, "");
  o.push("**Checked:** " + r.categoriesAssessed.join(", ") + ".", "", "**Not checked:** " + r.notAssessed.join("; ") + ".", "");
  r.limitations.forEach((l) => o.push(`- ${l}`));
  o.push("", "---", "Created by Vatsal Shah. VigilSutra reports engineering evidence, not certification or legal advice.", "");
  return o.join("\n");
}

const md = (s: string): string =>
  htmlEsc(s)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");

/** Selectable colour themes. "mix" is a light page with a dark verdict panel. */
export const THEMES = ["auto", "light", "dark", "mix"] as const;
export type Theme = (typeof THEMES)[number];

const LIGHT = "--bg:#f6f7fb;--card:#fff;--text:#161a2b;--muted:#586079;--line:#dde1ee;--accent:#3b46d9;--crit:#7a0f1a;--high:#b03024;--med:#8a5800;--low:#1d4fc4;--info:#4b5563;--ok:#0f7a4d;--on:#fff";
const DARK = "--bg:#0d111c;--card:#151b2e;--text:#e8ebf7;--muted:#9aa4c2;--line:#27304f;--accent:#8c96ff;--crit:#ff6b7d;--high:#ff8a80;--med:#f2c35b;--low:#7aa7ff;--info:#9aa4c2;--ok:#52d6a0;--on:#0d111c";

const CSS = `
:root{${LIGHT}}
@media (prefers-color-scheme:dark){:root[data-theme=auto]{${DARK}}}
:root[data-theme=dark]{${DARK}}
:root[data-theme=mix] .hero{${DARK};color:var(--text)}
@media print{:root[data-theme]{${LIGHT}}:root[data-theme=mix] .hero{${LIGHT}}#themes,#tools{display:none}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:62rem;margin:0 auto;padding:1.5rem 1rem 4rem}h1{font-size:1.9rem;margin:.2rem 0}h2{margin:2.2rem 0 .7rem;font-size:1.35rem}
.meta{color:var(--muted);font-size:.9rem}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem 1.2rem;margin:.8rem 0}
.lead{font-size:1.15rem;font-weight:600}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(8.5rem,1fr));gap:.7rem}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:.7rem 1rem}.stat b{display:block;font-size:1.7rem;line-height:1.1}.stat span{color:var(--muted);font-size:.85rem}
.bar{height:.5rem;border-radius:99px;background:var(--line);margin-top:.5rem;overflow:hidden}.bar i{display:block;height:100%}
.sev{display:inline-block;padding:.05rem .55rem;border-radius:6px;font-size:.75rem;font-weight:700;text-transform:uppercase;color:var(--on)}
.filters{display:flex;flex-wrap:wrap;gap:.4rem 1.1rem;border:0;padding:0;margin:.6rem 0}.filters label{cursor:pointer;min-height:2rem;display:inline-flex;align-items:center;gap:.35rem}
${SEV.map((s) => `body:has(#show-${s}:not(:checked)) .f-${s}{display:none}`).join("")}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}.low{background:var(--low)}.info{background:var(--info)}
.chip{display:inline-block;padding:.05rem .55rem;border-radius:99px;border:1px solid var(--line);font-size:.78rem;color:var(--muted);margin-right:.3rem}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:.5rem 0;padding:.1rem 1rem}summary{cursor:pointer;padding:.7rem 0;font-weight:600}
summary:focus-visible{outline:3px solid var(--accent);border-radius:6px}.where{font-family:ui-monospace,Consolas,monospace;font-size:.88rem;color:var(--muted);word-break:break-all}
pre,code{font-family:ui-monospace,Consolas,monospace}pre{background:#0f1424;color:#e7ebfa;padding:.7rem .9rem;border-radius:8px;overflow:auto;font-size:.85rem;white-space:pre-wrap;word-break:break-word}
code{background:color-mix(in srgb,var(--line) 55%,transparent);padding:.1em .35em;border-radius:5px;font-size:.88em}table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border-bottom:1px solid var(--line);padding:.45rem .5rem;text-align:left;vertical-align:top}th{color:var(--muted);font-size:.75rem;text-transform:uppercase}.tw{overflow-x:auto}
a{color:var(--accent)}dt{font-weight:700;margin-top:.5rem}dd{margin:0 0 .3rem 0;color:var(--muted)}footer{color:var(--muted);font-size:.85rem;margin-top:2.5rem}
.hero .lead{margin:.2rem 0}.verdict{font-size:1.5rem;font-weight:800;margin:.2rem 0}.themes{display:flex;flex-wrap:wrap;gap:.4rem;margin:.4rem 0}.themes[hidden]{display:none}.themes button{font:inherit;font-size:.85rem;cursor:pointer;min-height:2rem;padding:.1rem .8rem;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}.themes button[aria-pressed=true]{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent)}button:focus-visible,input:focus-visible,a:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.donut{display:flex;flex-wrap:wrap;gap:1.2rem;align-items:center}.donut svg{width:9rem;height:9rem}.donut circle{fill:none;stroke-width:6}.donut text{font:700 9px system-ui,sans-serif;fill:var(--text)}.donut ul,.hot{list-style:none;padding:0;margin:0}.donut li{margin:.25rem 0}.d-critical{stroke:var(--crit)}.d-high{stroke:var(--high)}.d-medium{stroke:var(--med)}.d-low{stroke:var(--low)}.d-info{stroke:var(--info)}.hot li{margin:.5rem 0}.stack{display:flex}select{font:inherit;padding:.25rem .5rem;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}
#tools[hidden]{display:none}input[type=search]{font:inherit;padding:.3rem .6rem;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}button.copy{font:inherit;font-size:.8rem;cursor:pointer;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--text)}
@media print{details{break-inside:avoid}details>*{display:block}}`;

/** Enhances the report; everything stays readable without it. It only reads text and never builds markup from data. */
const SCRIPT = `
(() => {
  const byId = (id) => document.getElementById(id);
  const root = document.documentElement;
  const themes = [...document.querySelectorAll("[data-theme-set]")];
  const known = themes.map((b) => b.dataset.themeSet);
  const paint = (name) => {
    root.dataset.theme = name;
    for (const b of themes) b.setAttribute("aria-pressed", String(b.dataset.themeSet === name));
  };
  let saved = null;
  try { saved = localStorage.getItem("vigilsutra-theme"); } catch {}
  const asked = new URLSearchParams(location.search).get("theme");
  paint([asked, saved, root.dataset.theme].find((t) => known.includes(t)) || "auto");
  for (const b of themes) b.addEventListener("click", () => {
    paint(b.dataset.themeSet);
    try { localStorage.setItem("vigilsutra-theme", b.dataset.themeSet); } catch {}
  });
  if (byId("themes")) byId("themes").hidden = false;
  addEventListener("beforeprint", () => { for (const el of document.querySelectorAll("details")) el.open = true; });
  const cards = [...document.querySelectorAll("details.finding")];
  const rows = [...document.querySelectorAll("tbody:not(.waived) tr")];
  const holder = byId("findings");
  const home = holder ? [...holder.childNodes] : [];
  const apply = () => {
    const words = byId("q").value.toLowerCase().split(/\\s+/).filter(Boolean);
    const hideTests = byId("notest").checked;
    const category = byId("cat").value;
    const match = (el) => !(hideTests && el.dataset.test) && (!category || el.dataset.cat === category) && words.every((w) => el.textContent.toLowerCase().includes(w));
    let shown = 0;
    for (const el of cards) { el.hidden = !match(el); if (!el.hidden) shown++; }
    for (const el of rows) el.hidden = !match(el);
    byId("count").textContent = shown + " of " + cards.length + " findings shown";
  };
  const group = () => {
    const by = byId("groupby").value;
    if (!by) { holder.replaceChildren(...home); return; }
    const sets = new Map();
    for (const el of cards) sets.set(el.dataset[by], [...(sets.get(el.dataset[by]) || []), el]);
    holder.replaceChildren(...[...sets.keys()].sort().flatMap((name) => {
      const title = document.createElement("h3");
      title.textContent = name;
      return [title, ...sets.get(name)];
    }));
  };
  for (const button of document.querySelectorAll("button.copy")) {
    button.hidden = false;
    button.addEventListener("click", () => navigator.clipboard.writeText(button.dataset.copy).then(() => { button.textContent = "Copied"; }));
  }
  if (!holder) return;
  byId("tools").hidden = false;
  byId("q").addEventListener("input", apply);
  byId("notest").addEventListener("change", apply);
  byId("groupby").addEventListener("change", group);
  byId("cat").addEventListener("change", apply);
})();
`;
const SCRIPT_HASH = createHash("sha256").update(SCRIPT).digest("base64");

const RULE_PAGE = "https://github.com/shahvatsalofficial/vigilsutra/blob/main/docs/rules.md#";
/** A link to the rule's page, for rules that ship with the tool. It is only followed when the reader clicks it. */
function rulePage(f: Finding): string {
  if (!/^VS-(?!CUSTOM|EXT)[A-Z]+-[0-9]+$/.test(f.ruleId)) return "";
  const anchor = `${f.ruleId}: ${f.title}`.toLowerCase().replace(/[^a-z0-9 _-]/g, "").replace(/ /g, "-");
  return `<dt>Rule page</dt><dd><a href="${RULE_PAGE}${htmlEsc(anchor)}" rel="noopener noreferrer">${htmlEsc(f.ruleId)} in the rule list</a></dd>`;
}

function findingHtml(f: Finding, i: number): string {
  return `<details class="finding f-${f.severity}" data-path="${htmlEsc(f.path)}"${f.pathContext ? ' data-test="1"' : ""} data-rule="${htmlEsc(f.ruleId)}" data-cat="${htmlEsc(f.category)}" id="f-${htmlEsc(f.fingerprint.slice(0, 12))}"${(f.severity === "critical" || f.severity === "high") && !f.pathContext ? " open" : ""}>
<summary><span class="sev ${f.severity}">${f.severity}</span> ${htmlEsc(f.ruleId)}: ${htmlEsc(f.title)}</summary>
<p class="where">${htmlEsc(f.path)}:${f.startLine}</p>
<p><span class="chip">${htmlEsc(f.status)}</span><span class="chip">confidence ${htmlEsc(f.confidence)}</span>${f.pathContext ? '<span class="chip">test, example or vendored path</span>' : ""}${f.cwe.map((c) => `<span class="chip">${htmlEsc(c)}</span>`).join("")}</p>
<p><strong>Evidence${f.redacted ? " (redacted)" : ""}</strong></p><pre>${htmlEsc(f.excerpt)}</pre>${f.note ? `\n<p><strong>Note</strong> ${htmlEsc(f.note)}</p>` : ""}
<dl><dt>Why it matters</dt><dd>${htmlEsc(f.description)}</dd><dt>Fix</dt><dd>${htmlEsc(f.remediation)}</dd><dt>Verify</dt><dd>${htmlEsc(f.verification)}</dd>${rulePage(f)}<dt>May be a false positive when</dt><dd>${htmlEsc(f.falsePositives)}</dd></dl>
<p class="meta">Finding ${i}. Fingerprint <code>${htmlEsc(f.fingerprint)}</code> <button type="button" class="copy" data-copy="${htmlEsc(f.fingerprint)}" hidden>Copy</button></p>
</details>`;
}

/** The HTML stays small enough to open and share; the JSON report always holds everything. */
const ROW_CAP = 150;
const DETAIL_CAP = 50;

/** Share of each severity as a ring. The numbers are written beside it, so colour is not the only cue. */
function donut(r: ScanResult): string {
  let offset = 25;
  const rings = SEV.filter((s) => r.summary.bySeverity[s])
    .map((s) => {
      const share = (r.summary.bySeverity[s] / r.summary.total) * 100;
      const ring = `<circle class="d-${s}" cx="21" cy="21" r="15.915" stroke-dasharray="${share.toFixed(2)} ${(100 - share).toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"/>`;
      offset -= share;
      return ring;
    })
    .join("");
  const key = SEV.filter((s) => r.summary.bySeverity[s]).map((s) => `<li><span class="sev ${s}">${s}</span> ${r.summary.bySeverity[s]}</li>`).join("");
  return `<div class="card donut"><svg viewBox="0 0 42 42" role="img" aria-label="Findings by severity">${rings}<text x="21" y="24" text-anchor="middle">${r.summary.total}</text></svg><ul>${key}</ul></div>`;
}

/** The files with the most findings, each bar split by severity. */
function hotspots(r: ScanResult): string {
  const files = new Map<string, Finding[]>();
  for (const f of r.findings) if (f.path !== "." && !f.pathContext) files.set(f.path, [...(files.get(f.path) ?? []), f]);
  const top = [...files].sort((a, b) => b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1)).slice(0, 5);
  if (top.length < 2) return "";
  const most = top[0][1].length;
  const rows = top.map(([path, list]) => {
    const counts = SEV.map((s) => [s, list.filter((f) => f.severity === s).length] as const).filter(([, n]) => n);
    return `<li><span class="where">${htmlEsc(path)}</span> <span class="meta">${counts.map(([s, n]) => `${n} ${s}`).join(", ")}</span><div class="bar stack">${counts.map(([s, n]) => `<i class="${s}" style="width:${((n / most) * 100).toFixed(1)}%"></i>`).join("")}</div></li>`;
  });
  return `<h2>Files with the most findings</h2><ul class="hot">${rows.join("")}</ul>`;
}

/** One action per rule, worst and most frequent first. Test and example paths do not drive it. */
function fixFirst(r: ScanResult): { severity: Severity; title: string; count: number; first: Finding; places: string[] }[] {
  const groups = new Map<string, { severity: Severity; title: string; count: number; first: Finding; places: string[] }>();
  for (const f of r.findings) {
    if (f.pathContext || f.severity === "info") continue;
    const g = groups.get(f.ruleId) ?? { severity: f.severity, title: f.dependency ? "Upgrade packages with recorded advisories" : f.title, count: 0, first: f, places: [] };
    g.count++;
    if (g.places.length < 20) g.places.push(`${f.path}:${f.startLine}`);
    if (SEV.indexOf(f.severity) < SEV.indexOf(g.severity)) Object.assign(g, { severity: f.severity, first: f });
    groups.set(f.ruleId, g);
  }
  return [...groups.values()].sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || b.count - a.count);
}

export function toHtml(r: ScanResult, theme: Theme = "auto"): string {
  const max = Math.max(1, ...SEV.map((s) => r.summary.bySeverity[s]));
  const stats = SEV.map((s) => `<div class="stat"><b>${r.summary.bySeverity[s]}</b><span>${SEV_LABEL[s]}</span><div class="bar"><i class="${s}" style="width:${Math.round((r.summary.bySeverity[s] / max) * 100)}%"></i></div></div>`).join("");
  const confirmed = r.summary.byStatus["confirmed"] ?? 0;
  const potential = r.summary.byStatus["potential"] ?? 0;
  const actions = fixFirst(r);
  const urgent = actions.some((a) => a.severity === "critical" || a.severity === "high");
  const verdict = urgent ? "Do not release as is" : "No blocking findings from the implemented rules";
  let n = 0;
  // Findings arrive worst first, so what is cut is the least severe.
  const detailed = r.findings.slice(0, DETAIL_CAP);
  const linked = new Set(detailed);
  const link = (f: Finding, label: string): string => (linked.has(f) ? `<a href="#f-${htmlEsc(f.fingerprint.slice(0, 12))}">${label}</a>` : label);
  const own = r.findings.filter((f) => !f.dependency);
  const categories = [...new Set(r.findings.map((f) => f.category))].sort();
  const groups = SEV.map((s) => {
    const g = detailed.filter((f) => f.severity === s);
    if (!g.length) return "";
    return `<h3 class="f-${s}">${SEV_LABEL[s]} (${g.length})</h3>\n${g.map((f) => findingHtml(f, ++n)).join("\n")}`;
  }).join("\n");
  const rows = own.slice(0, ROW_CAP).map((f, i) => `<tr class="f-${f.severity}" data-cat="${htmlEsc(f.category)}"${f.pathContext ? ' data-test="1"' : ""}><td>${i + 1}</td><td><span class="sev ${f.severity}">${f.severity}</span></td><td>${htmlEsc(f.ruleId)}</td><td>${htmlEsc(f.title)}</td><td class="where">${link(f, `${htmlEsc(f.path)}:${f.startLine}`)}</td><td>${htmlEsc(f.status)}</td></tr>`).join("");
  const deps = r.findings
    .filter((f) => f.dependency)
    .slice(0, ROW_CAP)
    .map((f) => {
      const d = f.dependency!;
      return `<tr class="f-${f.severity}" data-cat="${htmlEsc(f.category)}"${f.pathContext ? ' data-test="1"' : ""}><td><span class="sev ${f.severity}">${f.severity}</span></td><td class="where">${link(f, htmlEsc(`${d.name}@${d.version}`))}</td><td>${d.ids.length}</td><td>${htmlEsc(d.fixedIn ?? "no single fix")}</td><td>${d.devOnly ? "development" : d.direct ? "direct" : "indirect or unknown"}</td></tr>`;
    })
    .join("");
  return `<!doctype html>
<html lang="en" data-theme="${theme}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${SCRIPT_HASH}'">
<meta name="color-scheme" content="light dark">
<title>VigilSutra AI audit report - ${htmlEsc(r.project.name)}</title>
<style>${CSS}</style></head><body><main>
<p class="meta">VigilSutra AI ${htmlEsc(r.tool.version)} &middot; rules ${htmlEsc(r.tool.rulesVersion)} &middot; ${htmlEsc(r.generatedAt)} &middot; offline, read-only</p>
<div id="themes" class="themes" role="group" aria-label="Colour theme" hidden>${THEMES.map((t) => `<button type="button" data-theme-set="${t}" aria-pressed="${t === theme}">${t[0].toUpperCase()}${t.slice(1)}</button>`).join("")}</div>
<h1>Audit report: ${htmlEsc(r.project.name)}</h1>
<p class="meta">Detected: ${htmlEsc(r.project.detected.join(", ") || "none")}</p>
<div class="card hero"><p class="verdict">${verdict}</p><p class="lead">${htmlEsc(plainSummary(r))}</p>
<p class="meta">Confirmed by evidence: <strong>${confirmed}</strong> &middot; Potential (needs a person to confirm): <strong>${potential}</strong> &middot; Total: <strong>${r.summary.total}</strong>${r.summary.baselineSuppressed ? ` &middot; Hidden by baseline: ${r.summary.baselineSuppressed}` : ""}</p></div>
<div class="grid">${stats}</div>
${r.summary.total ? donut(r) : ""}
${actions.length ? `<h2>Fix first</h2><ol>${actions.slice(0, 10).map((a) => `<li><span class="sev ${a.severity}">${a.severity}</span> ${link(a.first, `<strong>${htmlEsc(a.first.ruleId)}</strong> ${htmlEsc(a.title)}`)} (${a.count}) <span class="where">${htmlEsc(a.first.path)}:${a.first.startLine}</span> <button type="button" class="copy" data-copy="${htmlEsc(a.places.join("\n"))}" hidden>Copy locations</button></li>`).join("")}</ol>${actions.length > 10 ? `<p class="meta">${actions.length - 10} more rules are listed below.</p>` : ""}` : ""}
${hotspots(r)}
<h2>How to read this report</h2>
<dl>${READING_GUIDE.map(([k, v]) => `<dt>${htmlEsc(k)}</dt><dd>${md(v)}</dd>`).join("")}</dl>
<h2>All findings</h2>
${r.findings.length ? `<div id="tools" class="filters" hidden><label>Search <input type="search" id="q" placeholder="rule, path or text"></label><label><input type="checkbox" id="notest"> Hide test and example paths</label><label>Category <select id="cat"><option value="">All</option>${categories.map((c) => `<option>${htmlEsc(c)}</option>`).join("")}</select></label><label>Group details by <select id="groupby"><option value="">Severity</option><option value="path">File</option><option value="rule">Rule</option><option value="cat">Category</option></select></label><span id="count" class="meta" aria-live="polite"></span></div>` : ""}
${r.findings.length ? `<fieldset class="filters"><legend class="meta">Show severities</legend>${SEV.filter((s) => r.summary.bySeverity[s]).map((s) => `<label><input type="checkbox" id="show-${s}" checked> ${SEV_LABEL[s]} (${r.summary.bySeverity[s]})</label>`).join("")}</fieldset>` : ""}
${r.findings.length ? `<div class="tw card"><table><thead><tr><th>#</th><th>Severity</th><th>Rule</th><th>What</th><th>Where</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>` : "<p>No findings from the implemented rules. This is not proof of security.</p>"}
${deps ? `<h2>Dependencies</h2><div class="tw card"><table><thead><tr><th>Severity</th><th>Package</th><th>Advisories</th><th>Fixed in</th><th>Use</th></tr></thead><tbody>${deps}</tbody></table></div>` : ""}
<h2>Details</h2>
${r.findings.length > detailed.length || own.length > ROW_CAP ? `<p class="card">To keep this file small it shows details for the ${detailed.length} most severe of ${r.findings.length} findings, and at most ${ROW_CAP} table rows. results.json holds every finding.</p>` : ""}
${groups ? `<div id="findings">\n${groups}\n</div>` : "<p>Nothing to show.</p>"}
${r.waived?.length ? `<h2>Waived findings (${r.waived.length})</h2><div class="tw card"><table><thead><tr><th>Rule</th><th>Where</th><th>Accepted by</th><th>Until</th><th>Reason</th></tr></thead><tbody class="waived">${r.waived.slice(0, ROW_CAP).map((w) => `<tr><td>${htmlEsc(w.ruleId)}</td><td class="where">${htmlEsc(`${w.path}:${w.line}`)}</td><td>${htmlEsc(w.owner)}</td><td>${htmlEsc(w.until)}</td><td>${htmlEsc(w.reason ?? "no reason given")}</td></tr>`).join("")}</tbody></table></div>` : ""}
<h2>Next steps</h2><ol>${NEXT_STEPS.map((t) => `<li>${md(t)}</li>`).join("")}</ol>
${r.findings.length ? `<div class="card"><p>Accept what exists today and fail only on new findings:</p><pre>vigilsutra baseline --out .vigilsutra-baseline.json\nvigilsutra audit --baseline .vigilsutra-baseline.json --fail-on high</pre></div>` : ""}
<h2>Scope and limits</h2>
<div class="card"><p>Scanned ${r.scope.filesScanned} files. Skipped: ${r.scope.skippedIgnored} ignored, ${r.scope.skippedSymlinks} symlinks (never followed), ${r.scope.skippedTooLarge} too large, ${r.scope.skippedBinary} binary.</p>
<p><strong>Checked:</strong> ${htmlEsc(r.categoriesAssessed.join(", "))}.</p><p><strong>Not checked:</strong> ${htmlEsc(r.notAssessed.join("; "))}.</p>
<ul>${r.limitations.map((l) => `<li>${htmlEsc(l)}</li>`).join("")}</ul></div>
<footer>Created by Vatsal Shah. VigilSutra reports engineering evidence, not certification or legal advice. This file is self-contained and loads nothing from the network.</footer>
</main><script>${SCRIPT}</script></body></html>
`;
}
