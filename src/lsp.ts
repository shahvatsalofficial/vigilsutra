/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { basename, extname, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { audit, VERSION } from "./engine.js";
import { loadPolicy, makeIgnoreMatcher, DEFAULT_POLICY } from "./policy.js";
import { findRule } from "./rules/index.js";
import { cleanText } from "./safe-text.js";
import type { Finding, ScannedFile, Severity } from "./types.js";

/**
 * A small Language Server over standard input and output: findings for the file being edited.
 * It reads only the text the editor sends and the project's policy, writes nothing and opens no connection.
 */

const MAX_MESSAGE = 8 * 1024 * 1024;
const LEVEL: Record<Severity, number> = { critical: 1, high: 1, medium: 2, low: 3, info: 4 };

type Message = { id?: unknown; method?: unknown; params?: any };

export function lspHandler(fallbackRoot: string): (message: Message) => object[] {
  let root = fallbackRoot;
  const open = new Map<string, Finding[]>();

  const diagnose = (uri: string, text: string): Finding[] => {
    let path: string;
    try {
      path = relative(root, fileURLToPath(uri)).replace(/\\/g, "/");
    } catch {
      return [];
    }
    // A file outside the workspace is judged by its name alone.
    if (path.startsWith("..") || /^[A-Za-z]:/.test(path)) path = basename(path);
    if (!path || Buffer.byteLength(text) > DEFAULT_POLICY.maxFileSize) return [];
    try {
      const policy = loadPolicy(root);
      if (makeIgnoreMatcher(policy.ignore)(path)) return [];
      const file: ScannedFile = { path, name: basename(path).toLowerCase(), ext: extname(path).toLowerCase(), text, lines: text.split(/\r\n|\n|\r/) };
      return audit({ root, policy, files: [file], evidenceOnly: true, history: false, advisories: false }).findings;
    } catch {
      // A broken policy file must not take the editor's server down.
      return [];
    }
  };

  const publish = (uri: string, text: string | null): object => {
    const findings = text === null ? [] : diagnose(uri, text);
    if (text === null) open.delete(uri);
    else open.set(uri, findings);
    return {
      jsonrpc: "2.0",
      method: "textDocument/publishDiagnostics",
      params: {
        uri,
        diagnostics: findings.map((f) => ({
          range: { start: { line: f.startLine - 1, character: 0 }, end: { line: f.endLine - 1, character: 10000 } },
          severity: LEVEL[f.severity],
          code: f.ruleId,
          source: "vigilsutra",
          message: cleanText(`${f.title}. ${f.remediation}`, 600)
        }))
      }
    };
  };

  return (m) => {
    const method = typeof m?.method === "string" ? m.method : "";
    const params = m?.params ?? {};
    const uri: unknown = params.textDocument?.uri;
    const reply = (body: object): object[] => (typeof m.id === "string" || typeof m.id === "number" ? [{ jsonrpc: "2.0", id: m.id, ...body }] : []);
    if (method === "initialize") {
      const folder: unknown = params.workspaceFolders?.[0]?.uri ?? params.rootUri;
      if (typeof folder === "string") {
        try {
          root = fileURLToPath(folder);
        } catch {
          /* keep the folder the server was started for */
        }
      }
      return reply({ result: { capabilities: { textDocumentSync: { openClose: true, change: 1 }, hoverProvider: true, codeActionProvider: true }, serverInfo: { name: "vigilsutra", version: VERSION } } });
    }
    if (method === "shutdown") return reply({ result: null });
    if (typeof uri === "string") {
      if (method === "textDocument/didOpen" && typeof params.textDocument.text === "string") return [publish(uri, params.textDocument.text)];
      if (method === "textDocument/didChange") {
        const text: unknown = params.contentChanges?.at?.(-1)?.text;
        return typeof text === "string" ? [publish(uri, text)] : [];
      }
      if (method === "textDocument/didClose") return [publish(uri, null)];
      if (method === "textDocument/codeAction") {
        const line = Number(params.range?.start?.line) + 1;
        const here = (open.get(uri) ?? []).filter((f) => line >= f.startLine && line <= f.endLine);
        return reply({ result: here.map((f) => ({ title: `Explain ${f.ruleId}`, kind: "quickfix", command: { title: `Explain ${f.ruleId}`, command: "vigilsutra.explain", arguments: [f.ruleId] } })) });
      }
      if (method === "textDocument/hover") {
        const line = Number(params.position?.line) + 1;
        const here = (open.get(uri) ?? []).filter((f) => line >= f.startLine && line <= f.endLine);
        const value = here.map((f) => {
          const r = findRule(f.ruleId)!;
          return `**${r.id}** ${r.title} (${f.severity})\n\n${r.description}\n\n*Fix:* ${r.remediation}\n\n*May be wrong when:* ${r.falsePositives}`;
        }).join("\n\n---\n\n");
        return reply({ result: value ? { contents: { kind: "markdown", value } } : null });
      }
    }
    return reply({ error: { code: -32601, message: "method not found" } });
  };
}

export function serveLsp(root: string, input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): void {
  const handle = lspHandler(root);
  let buffer = Buffer.alloc(0);
  input.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.from(chunk)]);
    for (;;) {
      const end = buffer.indexOf("\r\n\r\n");
      if (end < 0) break;
      const length = Number(/content-length: *(\d+)/i.exec(buffer.toString("latin1", 0, end))?.[1]);
      // Without a believable length the stream cannot be followed any further.
      if (!Number.isInteger(length) || length > MAX_MESSAGE) process.exit(1);
      if (buffer.length < end + 4 + length) break;
      const body = buffer.toString("utf8", end + 4, end + 4 + length);
      buffer = buffer.subarray(end + 4 + length);
      let message: Message;
      try {
        message = JSON.parse(body) as Message;
      } catch {
        continue;
      }
      if (message?.method === "exit") process.exit(0);
      for (const out of handle(message)) {
        const text = JSON.stringify(out);
        output.write(`Content-Length: ${Buffer.byteLength(text)}\r\n\r\n${text}`);
      }
    }
    if (buffer.length > MAX_MESSAGE + 4096) process.exit(1);
  });
}
