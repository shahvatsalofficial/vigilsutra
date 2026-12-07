/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { TOKENS } from "./rules/tokens.js";
/** Replace `[start,end)` of `text` with a fixed marker. Never reveals length or prefix. */
export function redactSpan(text: string, span?: [number, number]): string {
  if (!span) return text;
  return text.slice(0, span[0]) + "[REDACTED]" + text.slice(span[1]);
}

/** Collapse whitespace and cap length so excerpts stay small and diff-stable. */
export function tidy(excerpt: string, max = 200): string {
  // Control characters (for example ANSI escapes) in scanned files must never reach a terminal or report.
  const t = excerpt.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "?").replace(/\s+/g, " ").trim();
  return t.length > max ? t.slice(0, max) + "…" : t;
}

/** Defence in depth: scrub well-known token shapes that survive in any excerpt. */
const TOKEN_SHAPES: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /gh[pousr]_[A-Za-z0-9]{30,}/g,
  /github_pat_[A-Za-z0-9_]{30,}/g,
  /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*/g,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  /npm_[A-Za-z0-9]{36,}/g,
  /(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}/g,
  /AIza[0-9A-Za-z_-]{35}/g,
  /AccountKey=[A-Za-z0-9+/]{40,}={0,2}/g,
  /glpat-[A-Za-z0-9_-]{20,}/g,
  // The capture group is not needed here: the whole match is replaced.
  ...TOKENS.map((t) => new RegExp(t.shape.source, t.shape.flags + "g"))
];

export function scrubTokens(s: string): string {
  let out = s;
  for (const re of TOKEN_SHAPES) out = out.replace(re, "[REDACTED]");
  return out;
}
