/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Status = "confirmed" | "potential" | "informational" | "not-assessed" | "resolved";

export const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
export const CONFIDENCE_ORDER: Confidence[] = ["low", "medium", "high"];

export interface ScannedFile {
  /** POSIX-style path relative to the scan root. */
  path: string;
  /** Lower-case file name. */
  name: string;
  /** Lower-case extension including dot, or "". */
  ext: string;
  text: string;
  lines: string[];
  /** For a version read from history: the oldest commit date seen holding it. */
  firstSeen?: string;
  /** Context added to every finding in this file. */
  note?: string;
  /** Names in this file that trace to a request-like value, including through a relative import. */
  tainted?: ReadonlySet<string>;
}

/** A raw match produced by a rule; the engine turns it into a Finding. */
export interface Hit {
  line: number;
  endLine?: number;
  /** Text of the offending line(s). Redacted by the engine if `secret` is set. */
  excerpt?: string;
  /** Offset of the match inside `excerpt`, used to show the right part of a long line. */
  at?: number;
  /** The secret value this hit is about; used only to group repeats, never reported. */
  value?: string;
  /** Every secret value on the line; the engine redacts each one from every excerpt of that line. */
  secrets?: string[];
  /** Overrides rule defaults when the hit is weaker/stronger than the rule baseline. */
  confidence?: Confidence;
  severity?: Severity;
  note?: string;
}

export interface Rule {
  id: string;
  version: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  status: Status;
  /** CWE ids for orientation only; not a compliance claim. */
  cwe?: string[];
  description: string;
  remediation: string;
  falsePositives: string;
  verification: string;
  /** Specialist role (see docs/agent-contract.md). */
  agent: string;
  applies(file: ScannedFile): boolean;
  check(file: ScannedFile): Hit[];
}

/** What is known about a package with recorded advisories. */
export interface DependencyInfo {
  ecosystem: string;
  name: string;
  version: string;
  advisories: { id: string; severity: Severity; fixed?: string; aliases?: string[] }[];
  /** Some advisory for this version is on the known-exploited list of the intel bundle in use. */
  /** A malicious-package report or a campaign entry covers this version. */
  malicious?: boolean;
  /** Every advisory that matched was retracted by its publisher. */
  withdrawn?: boolean;
  exploited?: boolean;
  /** The highest exploit-probability score (0 to 1) among its advisories, from the intel bundle in use. */
  epss?: number;
  /** Where that score ranks among all scored CVEs, 0 to 1. */
  epssPercentile?: number;
  /** CISA's earliest remediation due date among the known-exploited CVEs, YYYY-MM-DD. */
  kevDue?: string;
  /** CISA records use in ransomware campaigns. */
  ransomware?: boolean;
  ids: string[];
  /** The lowest recorded version that no advisory covers. */
  fixedIn?: string;
  direct?: boolean;
  /** The manifest says it is used for development or tests only. */
  devOnly?: boolean;
  /** Packages from a direct dependency down to the one that requires this one. */
  introducedBy?: string[];
}

export interface Finding {
  id: string;
  fingerprint: string;
  ruleId: string;
  ruleVersion: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  status: Status;
  agent: string;
  path: string;
  startLine: number;
  endLine: number;
  evidenceType: "source-line" | "file-presence" | "file-absence";
  excerpt: string;
  redacted: boolean;
  description: string;
  remediation: string;
  falsePositives: string;
  verification: string;
  cwe: string[];
  mappingNote: string;
  note?: string;
  /** "test-or-example" when the path looks like a test, fixture, example, archive or vendored code. */
  pathContext?: "test-or-example";
  baseline?: boolean;
  dependency?: DependencyInfo;
}

export interface ScopeStats {
  root: string;
  filesScanned: number;
  bytesScanned: number;
  skippedIgnored: number;
  skippedSymlinks: number;
  skippedTooLarge: number;
  skippedBinary: number;
  skippedUnreadable: number;
  truncated: boolean;
  truncatedReason?: string;
  policy?: { source: string; userIgnorePatterns: number; disabledRules: string[]; limitsOverridden: boolean };
  /** Findings dropped because one rule matched more than the per-file cap. */
  cappedFindings?: number;
}

/** A finding a waiver hid, so the report can show who accepted what and until when. */
export interface AppliedWaiver {
  ruleId: string;
  path: string;
  line: number;
  owner: string;
  until: string;
  reason?: string;
}

export interface ScanResult {
  schemaVersion: "1.0";
  tool: { name: "vigilsutra"; version: string; rulesVersion: string };
  generatedAt: string;
  mode: "local";
  project: { name: string; detected: string[] };
  scope: ScopeStats;
  summary: {
    total: number;
    bySeverity: Record<Severity, number>;
    byStatus: Record<string, number>;
    baselineSuppressed: number;
    waiversApplied: number;
    waiversExpired: number;
  };
  categoriesAssessed: string[];
  notAssessed: string[];
  limitations: string[];
  findings: Finding[];
  /** Present when at least one waiver hid a finding. */
  waived?: AppliedWaiver[];
  /** Where the advisory data came from and when it was made. Absent when matching was skipped. */
  intel?: {
    source: "bundle" | "snapshot";
    generatedAt: string;
    /** True when known-exploited or exploit-score data was loaded from the bundle. */
    threat?: boolean;
    /** True when that data carries remediation due dates. */
    kevDates?: boolean;
    /** True when the bundle's end-of-life dates were applied. */
    eol?: boolean;
  };
}
