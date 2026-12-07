/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

/**
 * Checks a file obtained outside this tool against a published SHA-256 and, optionally, a detached
 * Ed25519 signature. VigilSutra itself never downloads anything.
 */
export function verifyFile(file: string, checks: { sha256?: string; signature?: string; publicKey?: string }): string[] {
  const data = readFileSync(file);
  const passed: string[] = [];
  if (checks.sha256 !== undefined) {
    const actual = createHash("sha256").update(data).digest("hex");
    if (actual !== checks.sha256.trim().toLowerCase()) throw new Error(`SHA-256 does not match: file is ${actual}`);
    passed.push("SHA-256");
  }
  if (checks.signature !== undefined || checks.publicKey !== undefined) {
    if (checks.signature === undefined || checks.publicKey === undefined) throw new Error("--signature and --public-key go together");
    const key = createPublicKey(readFileSync(checks.publicKey));
    if (key.asymmetricKeyType !== "ed25519") throw new Error("the public key must be an Ed25519 key");
    if (!verify(null, data, key, readFileSync(checks.signature))) throw new Error("signature does not match this file and key");
    passed.push("signature");
  }
  if (!passed.length) throw new Error("give --sha256, or --signature with --public-key");
  return passed;
}
