/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Writes the man page from the real help text: node docs/gen-man.mjs > docs/vigilsutra.1
import { spawnSync } from "node:child_process";

const help = spawnSync(process.execPath, ["dist/cli.js", "--help"], { encoding: "utf8" }).stdout;
// One pass, so no escape is escaped again: backslash, hyphen, and a leading roff control character.
const roff = (s) => s.replace(/[\\-]|^[.']/gm, (c) => (c === "\\" ? "\\e" : c === "-" ? "\\-" : `\\&${c}`));
const [, ...rest] = help.split("\n");
process.stdout.write(`.TH VIGILSUTRA 1 "" "VigilSutra AI" "User Commands"
.SH NAME
vigilsutra \\- offline, read\\-only security and privacy auditor
.SH DESCRIPTION
.nf
${roff(rest.join("\n").trim())}
.fi
.SH SEE ALSO
https://github.com/shahvatsalofficial/vigilsutra
`);
