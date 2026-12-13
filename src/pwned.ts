/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { createHash } from "node:crypto";

/**
 * Looks up a SHA-1 of `value` in a local range file of `HASH:count` lines.
 * The value is not returned and nothing is contacted.
 */
export function pwned(value: string, rangeText: string): "present" | "absent" {
  const hash = createHash("sha1").update(value, "utf8").digest("hex").toUpperCase();
  for (const line of rangeText.split(/\r?\n/)) {
    const [left, count] = line.trim().split(":");
    if (left?.toUpperCase() === hash && Number(count) > 0) return "present";
  }
  return "absent";
}
