/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Finding, ScanResult } from "./types.js";

export interface Suppressed {
  finding: Finding;
  reason: string;
}

/** Kept beside the result, not inside it, so the published report format does not change. */
const kept = new WeakMap<ScanResult, Suppressed[]>();
export const keepSuppressed = (result: ScanResult, list: Suppressed[]): void => void kept.set(result, list);
export const suppressedOf = (result: ScanResult): Suppressed[] => kept.get(result) ?? [];
