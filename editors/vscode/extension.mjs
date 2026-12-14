/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createReader, frame } from "./wire.mjs";

const require = createRequire(import.meta.url);
const vscode = require("vscode");
const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "..", "dist", "cli.js");
const SEVERITY = { 1: 0, 2: 1, 3: 2, 4: 3 };

function start(folder) {
  const child = spawn(process.execPath, [cli, "lsp", folder], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  let next = 1;
  const waiters = new Map();
  const push = createReader((message) => {
    if (message.id !== undefined && waiters.has(message.id)) {
      waiters.get(message.id)(message);
      waiters.delete(message.id);
    }
    if (message.method === "textDocument/publishDiagnostics") onDiagnostics(message.params);
  });
  child.stdout.on("data", push);
  const send = (message) => child.stdin.write(frame(message));
  const request = (method, params) => new Promise((resolve) => {
    const id = next++;
    const timer = setTimeout(() => { waiters.delete(id); resolve(null); }, 3000);
    waiters.set(id, (message) => { clearTimeout(timer); resolve(message); });
    send({ jsonrpc: "2.0", id, method, params });
  });
  send({ jsonrpc: "2.0", id: next++, method: "initialize", params: { rootUri: vscode.Uri.file(folder).toString() } });
  send({ jsonrpc: "2.0", method: "initialized", params: {} });
  return { child, send, request };
}

let onDiagnostics = () => {};

export function activate(context) {
  const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? dirname(cli);
  const { child, send, request } = start(folder);
  const collection = vscode.languages.createDiagnosticCollection("vigilsutra");
  onDiagnostics = (params) => {
    if (!params?.uri) return;
    const rows = (params.diagnostics ?? []).map((d) => new vscode.Diagnostic(
      new vscode.Range(d.range.start.line, d.range.start.character, d.range.end.line, d.range.end.character),
      String(d.message ?? ""),
      SEVERITY[d.severity] ?? 1
    ));
    collection.set(vscode.Uri.parse(params.uri), rows);
  };
  const sync = (document) => {
    if (document.uri.scheme !== "file") return;
    send({ jsonrpc: "2.0", method: "textDocument/didOpen", params: { textDocument: { uri: document.uri.toString(), text: document.getText() } } });
  };
  context.subscriptions.push(collection, { dispose: () => child.kill() });
  context.subscriptions.push(vscode.workspace.onDidOpenTextDocument(sync));
  context.subscriptions.push(vscode.workspace.onDidChangeTextDocument((event) => sync(event.document)));
  context.subscriptions.push(vscode.workspace.onDidCloseTextDocument((document) => {
    send({ jsonrpc: "2.0", method: "textDocument/didClose", params: { textDocument: { uri: document.uri.toString() } } });
    collection.delete(document.uri);
  }));
  for (const document of vscode.workspace.textDocuments) sync(document);
  context.subscriptions.push(vscode.languages.registerHoverProvider({ scheme: "file" }, {
    provideHover: async (document, position) => {
      const reply = await request("textDocument/hover", { textDocument: { uri: document.uri.toString() }, position: { line: position.line, character: position.character } });
      const value = reply?.result?.contents?.value;
      return value ? new vscode.Hover(value) : undefined;
    }
  }));
  context.subscriptions.push(vscode.languages.registerCodeActionsProvider({ scheme: "file" }, {
    provideCodeActions: async (document, range) => {
      const reply = await request("textDocument/codeAction", { textDocument: { uri: document.uri.toString() }, range: { start: { line: range.start.line, character: 0 }, end: { line: range.end.line, character: 0 } } });
      return (reply?.result ?? []).map((action) => ({ title: action.title, command: { command: "vigilsutra.explain", title: action.title, arguments: action.command?.arguments ?? [] } }));
    }
  }));
  context.subscriptions.push(vscode.commands.registerCommand("vigilsutra.explain", (ruleId) => {
    const id = typeof ruleId === "string" ? ruleId : "";
    const out = spawn(process.execPath, [cli, "explain", id], { windowsHide: true });
    let text = "";
    out.stdout.on("data", (chunk) => { text += chunk; });
    out.on("close", () => vscode.window.showInformationMessage((text || id).slice(0, 400)));
  }));
}

export function deactivate() {}
