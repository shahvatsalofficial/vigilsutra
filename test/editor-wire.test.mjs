/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { createReader, frame } from "../editors/vscode/wire.mjs";

test("the editor wire drives the language server and never calls fetch", async () => {
  const ext = readFileSync("editors/vscode/extension.mjs", "utf8");
  assert.equal(/\bfetch\s*\(/.test(ext), false);
  assert.equal(JSON.parse(readFileSync("editors/vscode/package.json", "utf8")).dependencies, undefined);
  const root = mkdtempSync(join(tmpdir(), "vs-editor-"));
  writeFileSync(join(root, "app.js"), "eval(userInput)\n");
  const uri = pathToFileURL(join(root, "app.js")).href;
  const child = spawn(process.execPath, ["dist/cli.js", "lsp", root], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  const messages = [];
  const push = createReader((message) => messages.push(message));
  child.stdout.on("data", push);
  const send = (message) => child.stdin.write(frame(message));
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { rootUri: pathToFileURL(root).href } });
  send({ jsonrpc: "2.0", method: "initialized", params: {} });
  send({ jsonrpc: "2.0", method: "textDocument/didOpen", params: { textDocument: { uri, text: "eval(userInput)\n" } } });
  const found = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), 8000);
    const look = () => {
      const hit = messages.find((m) => m.method === "textDocument/publishDiagnostics" && m.params?.diagnostics?.some((d) => d.code === "VS-CODE-001"));
      if (hit) { clearTimeout(timer); resolve(hit); }
    };
    child.stdout.on("data", look);
    look();
  });
  child.kill();
  assert.ok(found, "language server did not publish VS-CODE-001");
});
