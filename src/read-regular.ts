/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from "node:fs";
import { sameIdentity } from "./git-index.js";

/**
 * The bytes of a regular file of at most `maxBytes`, or null. The file is opened first and then compared
 * with what the path names without following a link, so a swap between check and read changes nothing.
 */
export function readRegular(path: string, maxBytes: number): Buffer | null {
  let fd: number;
  try {
    // Neither flag exists on Windows. Elsewhere they refuse a link and keep a named pipe from blocking.
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch {
    return null;
  }
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > maxBytes || !sameIdentity(opened, lstatSync(path))) return null;
    return readFileSync(fd);
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}
