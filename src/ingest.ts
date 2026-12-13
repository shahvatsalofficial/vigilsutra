/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { basename, dirname, resolve } from "node:path";
import { audit, type ImportedFinding } from "./engine.js";
import { readRegular } from "./read-regular.js";
import { cleanText } from "./safe-text.js";
import type { ScannedFile, ScanResult, Severity } from "./types.js";

export const INGEST_TYPES = ["tfplan", "k8s", "sarif", "prowler", "helm", "scoutsuite", "steampipe"] as const;
export type IngestType = (typeof INGEST_TYPES)[number];

const MAX_INPUT = 64 * 1024 * 1024;
const MAX_OBJECTS = 20_000;
const MAX_DEPTH = 40;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const key = (k: string): string => k.replace(/[^\w./:-]/g, "_").slice(0, 120);
const safeName = (s: unknown): string => String(s ?? "").replace(/[^\w.-]+/g, "_").slice(0, 120) || "unnamed";

function virtual(path: string, lines: string[]): ScannedFile {
  const name = basename(path).toLowerCase();
  return { path, name, ext: name.slice(name.lastIndexOf(".")), text: lines.join("\n") + "\n", lines };
}

/* ---------- terraform show -json ---------- */

/** Writes resolved plan values as Terraform text, so the same rules judge them as judge source files. */
function hcl(values: Obj, sensitive: unknown, indent: string, depth: number, out: string[]): void {
  if (depth > MAX_DEPTH) return;
  const hidden = isObj(sensitive) ? sensitive : {};
  for (const [name, value] of Object.entries(values)) {
    if (value === null || value === undefined) continue;
    const mark = hidden[name];
    // A value Terraform marks sensitive is not read at all.
    if (mark === true) continue;
    else if (Array.isArray(value) && value.some(isObj)) {
      value.forEach((item, i) => {
        if (!isObj(item)) return;
        out.push(`${indent}${key(name)} {`);
        hcl(item, list(mark)[i], `${indent}  `, depth + 1, out);
        out.push(`${indent}}`);
      });
    } else if (isObj(value)) {
      out.push(`${indent}${key(name)} = {`);
      hcl(value, mark, `${indent}  `, depth + 1, out);
      out.push(`${indent}}`);
    } else if (typeof value === "string" && /^\s*[{[]/.test(value) && parsed(value) !== undefined) {
      // A policy document held as a string reads as itself, not as one escaped line.
      out.push(`${indent}${key(name)} = <<JSON`, ...JSON.stringify(parsed(value), null, 2).split("\n"), "JSON");
    } else {
      out.push(`${indent}${key(name)} = ${JSON.stringify(value)}`);
    }
  }
}

function parsed(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

function planFiles(data: unknown): ScannedFile[] {
  const root = isObj(data) && isObj(data.planned_values) ? data.planned_values.root_module : isObj(data) && isObj(data.values) ? data.values.root_module : undefined;
  if (!isObj(root)) throw new Error("not the output of `terraform show -json`: no planned_values.root_module or values.root_module");
  const files: ScannedFile[] = [];
  const seen = new Set<string>();
  const walk = (module: Obj, depth: number): void => {
    for (const r of list(module.resources)) {
      if (!isObj(r) || !isObj(r.values) || files.length >= MAX_OBJECTS) continue;
      let name = safeName(r.address);
      while (seen.has(name)) name += "_";
      seen.add(name);
      const lines = [`resource "${safeName(r.type)}" "${safeName(r.name)}" {`];
      hcl(r.values, r.sensitive_values, "  ", 0, lines);
      lines.push("}");
      files.push(virtual(`plan/${name}.tf`, lines));
    }
    if (depth < MAX_DEPTH) for (const child of list(module.child_modules)) if (isObj(child)) walk(child, depth + 1);
  };
  walk(root, 0);
  return files;
}

/* ---------- kubectl get -o json ---------- */

function yaml(value: unknown, indent: string, depth: number, out: string[]): void {
  if (depth > MAX_DEPTH) return;
  const scalar = (v: unknown): string => (typeof v === "string" && /^[A-Za-z_./][\w./:@-]*$/.test(v) && !/:$/.test(v) ? v : JSON.stringify(v));
  const nested = (v: unknown): boolean => (Array.isArray(v) ? v.length > 0 : isObj(v) && Object.keys(v).length > 0);
  if (Array.isArray(value)) {
    for (const item of value) {
      if (isObj(item) && nested(item)) {
        const inner: string[] = [];
        yaml(item, `${indent}  `, depth + 1, inner);
        inner[0] = `${indent}- ${inner[0].slice(indent.length + 2)}`;
        out.push(...inner);
      } else out.push(`${indent}- ${scalar(item)}`);
    }
    return;
  }
  if (!isObj(value)) return;
  for (const [name, v] of Object.entries(value)) {
    if (nested(v)) {
      out.push(`${indent}${key(name)}:`);
      yaml(v, Array.isArray(v) ? indent : `${indent}  `, depth + 1, out);
    } else out.push(`${indent}${key(name)}: ${Array.isArray(v) ? "[]" : isObj(v) ? "{}" : scalar(v)}`);
  }
}

function clusterFiles(data: unknown): ScannedFile[] {
  const items = isObj(data) && Array.isArray(data.items) ? data.items : [data];
  const files: ScannedFile[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (!isObj(item) || typeof item.kind !== "string" || typeof item.apiVersion !== "string" || files.length >= MAX_OBJECTS) continue;
    const meta = isObj(item.metadata) ? item.metadata : {};
    // Status and server bookkeeping are not configuration; Secret values are not read at all.
    const { status: _status, ...rest } = item;
    const { managedFields: _managed, annotations: _annotations, ...metadata } = meta;
    const shown: Obj = { ...rest, metadata };
    if (item.kind === "Secret") for (const field of ["data", "stringData"]) if (isObj(shown[field])) shown[field] = Object.fromEntries(Object.keys(shown[field] as Obj).map((k) => [k, "(not read)"]));
    let name = [item.kind, meta.namespace, meta.name].filter(Boolean).map(safeName).join(".");
    while (seen.has(name)) name += "_";
    seen.add(name);
    const lines: string[] = [];
    yaml({ apiVersion: item.apiVersion, kind: item.kind, ...shown }, "", 0, lines);
    files.push(virtual(`cluster/${name}.yaml`, lines));
  }
  if (!files.length) throw new Error("no Kubernetes object with apiVersion and kind (use `kubectl get ... -o json`)");
  return files;
}

/* ---------- other tools' results ---------- */

const severityFrom = (score: number): Severity => (score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low");

function sarifFindings(data: unknown): ImportedFinding[] {
  if (!isObj(data) || !Array.isArray(data.runs)) throw new Error("not a SARIF file: no runs");
  const out: ImportedFinding[] = [];
  for (const run of data.runs) {
    if (!isObj(run)) continue;
    const driver = isObj(run.tool) && isObj(run.tool.driver) ? run.tool.driver : {};
    const tool = cleanText(driver.name, 60) || "another tool";
    const rules = new Map(list(driver.rules).filter(isObj).map((r) => [r.id, r]));
    for (const result of list(run.results)) {
      if (!isObj(result) || out.length >= MAX_OBJECTS) continue;
      if (result.kind !== undefined && result.kind !== "fail") continue;
      const rule = rules.get(result.ruleId);
      const score = Number(rule && isObj(rule.properties) ? rule.properties["security-severity"] : NaN);
      const level = String(result.level ?? (rule && isObj(rule.defaultConfiguration) ? rule.defaultConfiguration.level : "warning"));
      const location = list(result.locations).find(isObj) as Obj | undefined;
      const physical = location && isObj(location.physicalLocation) ? location.physicalLocation : {};
      const artifact = isObj(physical.artifactLocation) ? physical.artifactLocation : {};
      const region = isObj(physical.region) ? physical.region : {};
      const id = cleanText(result.ruleId, 80) || "unnamed";
      out.push({
        path: cleanText(artifact.uri, 300) || ".",
        line: Number.isInteger(region.startLine) && (region.startLine as number) > 0 ? (region.startLine as number) : 1,
        severity: Number.isFinite(score) && score > 0 ? severityFrom(score) : level === "error" ? "high" : level === "warning" ? "medium" : level === "note" ? "low" : "info",
        title: `${tool}: ${id}`,
        excerpt: id,
        note: cleanText(isObj(result.message) ? result.message.text : "", 400)
      });
    }
  }
  return uniqueImported(out);
}

function uniqueImported(items: ImportedFinding[]): ImportedFinding[] {
  const seen = new Set<string>();
  return items.filter((f) => {
    const k = `${f.path}\0${f.excerpt}\0${f.title ?? ""}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function scoutFindings(data: unknown): ImportedFinding[] {
  if (!isObj(data) || !isObj(data.services)) throw new Error("not ScoutSuite JSON: no services object");
  const out: ImportedFinding[] = [];
  for (const [service, body] of Object.entries(data.services)) {
    if (!isObj(body) || !isObj(body.findings)) continue;
    for (const [id, finding] of Object.entries(body.findings)) {
      if (!isObj(finding) || out.length >= MAX_OBJECTS) continue;
      const flagged = list(finding.flagged_items).length + list(finding.items).length;
      if (!flagged) continue;
      const level = String(finding.level ?? "warning").toLowerCase();
      out.push({
        path: `${safeName(service)}/${safeName(id)}`,
        line: 1,
        severity: level === "danger" ? "high" : level === "warning" ? "medium" : "low",
        title: `ScoutSuite: ${cleanText(finding.description, 160) || id}`,
        excerpt: cleanText(id, 120),
        note: cleanText(finding.rationale, 400)
      });
    }
  }
  return uniqueImported(out);
}

function steampipeFindings(data: unknown): ImportedFinding[] {
  const rows = Array.isArray(data) ? data : isObj(data) && Array.isArray(data.rows) ? data.rows : undefined;
  if (!rows || !rows.some((r) => isObj(r) && ("control_id" in r || "reason" in r) && "status" in r)) throw new Error("not Steampipe JSON: expected rows with control_id and status");
  return uniqueImported(rows.filter(isObj).filter((r) => String(r.status).toLowerCase() === "alarm").slice(0, MAX_OBJECTS).map((r): ImportedFinding => {
    const severity = String(r.severity ?? "high").toLowerCase();
    const id = cleanText(r.control_id ?? r.reason, 120) || "control";
    return {
      path: cleanText(r.resource ?? r.dimensions, 300) || ".",
      line: 1,
      severity: severity === "critical" || severity === "high" || severity === "medium" || severity === "low" ? severity : "high",
      title: `Steampipe: ${id}`,
      excerpt: id,
      note: cleanText(r.reason, 400)
    };
  }));
}

function prowlerFindings(data: unknown): ImportedFinding[] {
  if (!Array.isArray(data) || (data.length && !data.some((d) => isObj(d) && "status_code" in d))) throw new Error("not Prowler OCSF output: expected a JSON list of findings with status_code (prowler -M json-ocsf)");
  return uniqueImported(data.filter(isObj).filter((d) => d.status_code === "FAIL").slice(0, MAX_OBJECTS).map((d): ImportedFinding => {
    const info = isObj(d.finding_info) ? d.finding_info : {};
    const resource = list(d.resources).find(isObj) as Obj | undefined;
    const meta = isObj(d.metadata) ? d.metadata : {};
    const check = cleanText(meta.event_code ?? info.uid, 120) || "check";
    const severity = String(d.severity ?? "").toLowerCase();
    return {
      path: cleanText(resource?.uid ?? resource?.name, 300) || ".",
      line: 1,
      severity: severity === "critical" || severity === "high" || severity === "medium" || severity === "low" ? severity : severity === "fatal" ? "critical" : "info",
      title: `Prowler: ${cleanText(info.title, 160) || check}`,
      excerpt: check,
      note: cleanText(d.status_detail ?? info.desc, 400)
    };
  }));
}

const ORIGIN: Record<IngestType, string> = {
  tfplan: "Resolved values of a Terraform plan, written out as one file per resource under plan/. Line numbers refer to that rendering, not to your source.",
  k8s: "Objects exported from a cluster, written out as one file per object under cluster/. Line numbers refer to that rendering. Secret values were not read.",
  helm: "Helm output converted to a JSON list of Kubernetes objects. Same rendering as k8s. Secret values were not read.",
  sarif: "Results imported from a SARIF file made by another tool. VigilSutra did not check them. Duplicate rows were dropped.",
  prowler: "Failed checks imported from Prowler output. VigilSutra did not check them. Duplicate rows were dropped.",
  scoutsuite: "Flagged ScoutSuite findings. VigilSutra did not re-check them. Duplicate rows were dropped.",
  steampipe: "Steampipe rows whose status is alarm. VigilSutra did not re-check them. Duplicate rows were dropped."
};

/** Judges an export the user already has. Nothing is contacted and nothing in the file is run. */
export function ingest(file: string, type: IngestType): ScanResult {
  const abs = resolve(file);
  const raw = readRegular(abs, MAX_INPUT);
  if (!raw) throw new Error("the file cannot be read, is not a regular file, or is larger than 64 MB");
  const text = raw[0] === 0xff && raw[1] === 0xfe ? raw.toString("utf16le") : raw.toString("utf8");
  const data = parsed(text.replace(/^\ufeff/, ""));
  if (data === undefined) throw new Error("the file is not JSON");
  const files = type === "tfplan" ? planFiles(data) : type === "k8s" || type === "helm" ? clusterFiles(data) : [];
  const imported = type === "sarif" ? sarifFindings(data) : type === "prowler" ? prowlerFindings(data) : type === "scoutsuite" ? scoutFindings(data) : type === "steampipe" ? steampipeFindings(data) : undefined;
  const result = audit({ root: dirname(abs), files, imported, evidenceOnly: true, history: false, advisories: false, ignoreProjectPolicy: true });
  if (files.length >= MAX_OBJECTS || (imported?.length ?? 0) >= MAX_OBJECTS) {
    result.scope.truncated = true;
    result.scope.truncatedReason = `only the first ${MAX_OBJECTS} entries were read`;
  }
  result.limitations.unshift(ORIGIN[type]);
  return result;
}

/** Audit findings stay. Ingest rows with the same rule, path, line and excerpt are not added again. */
export function mergeScan(base: ScanResult, extra: ScanResult): ScanResult {
  const keys = new Set(base.findings.map((f) => `${f.ruleId}\0${f.path}\0${f.startLine}\0${f.excerpt}`));
  const added = extra.findings.filter((f) => !keys.has(`${f.ruleId}\0${f.path}\0${f.startLine}\0${f.excerpt}`));
  const findings = base.findings.concat(added);
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byStatus: Record<string, number> = {};
  for (const f of findings) {
    bySeverity[f.severity]++;
    byStatus[f.status] = (byStatus[f.status] ?? 0) + 1;
  }
  return {
    ...base,
    findings,
    summary: { ...base.summary, total: findings.length, bySeverity, byStatus },
    limitations: [...new Set([...extra.limitations, ...base.limitations])]
  };
}
