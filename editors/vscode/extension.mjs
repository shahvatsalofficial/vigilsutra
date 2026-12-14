/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const vscode = require("vscode");
const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = join(root, "dist", "cli.js");

function start(folder) {
  const child = spawn(process.execPath, [cli, "lsp", folder], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  return child;
}

export function activate(context) {
  const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? root;
  const child = start(folder);
  context.subscriptions.push({ dispose: () => child.kill() });
  context.subscriptions.push(vscode.commands.registerCommand("vigilsutra.explain", (ruleId) => {
    const id = typeof ruleId === "string" ? ruleId : "";
    const out = spawn(process.execPath, [cli, "explain", id], { windowsHide: true });
    let text = "";
    out.stdout.on("data", (chunk) => { text += chunk; });
    out.on("close", () => vscode.window.showInformationMessage(text.slice(0, 400) || id));
  }));
}

export function deactivate() {}
