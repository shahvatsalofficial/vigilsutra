/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Text that came from a scanned project, an advisory or another tool's export. Control and direction
 * characters are replaced and the length is capped before it reaches a terminal, a report or an assistant.
 */
export const cleanText = (value: unknown, max = 300): string =>
  String(value ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, " ")
    .replace(/ {2,}/g, " ")
    .trim()
    .slice(0, max);
