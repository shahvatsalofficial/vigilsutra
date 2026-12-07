/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/** `git-history/<commit>/<path>` is not a file a viewer can open: give the path and the commit apart. */
export function realPath(path: string): { path: string; commit?: string } {
  const past = /^git-history\/([0-9a-f]+)\/(.+)$/.exec(path);
  return past ? { path: past[2], commit: past[1] } : { path };
}
