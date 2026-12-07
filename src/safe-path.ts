/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { lstatSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

/**
 * Refuses to write through a link planted in a project: a repository could commit `report.html`, or a whole
 * folder, as a link to a file elsewhere on the machine. Only parts below `base` are judged, so a path the
 * user chose outside the project, such as /dev/stdout, is left alone.
 */
export function refuseLinks(base: string, target: string): void {
  const rel = relative(resolve(base), resolve(target));
  if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return;
  let at = resolve(base);
  for (const part of rel.split(sep)) {
    at = join(at, part);
    let link = false;
    try {
      link = lstatSync(at).isSymbolicLink();
    } catch {
      return; // Nothing exists from here on, so nothing can redirect the write.
    }
    if (link) throw new Error(`refusing to write through a link: ${at}`);
  }
}
