/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Renders the built docs site in Chrome at 360, 768 and 1280 and fails on horizontal page scroll.
// Skips when Chrome is not installed, unless VS_REQUIRE_CHROME=1.
// Matrix npm test may soft-skip after Chrome debug-port retries; site-viewports.yml requires Chrome.
// Uses a tiny ws:// client over node:net so Node 20 needs no --experimental-websocket.

import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { connect } from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

const root = join(import.meta.dirname, "..");
const WIDTHS = [360, 768, 1280];
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function chromePath() {
  const candidates = [
    process.env.CHROME_PATH,
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser"
  ].filter(Boolean);
  return candidates.find((p) => existsSync(p));
}

function serve(dir) {
  const types = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".json": "application/json", ".xml": "application/xml", ".webp": "image/webp" };
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    let rel = decodeURIComponent(url.pathname);
    if (rel.endsWith("/")) rel += "index.html";
    const file = join(dir, rel);
    if (!file.startsWith(dir) || !existsSync(file)) {
      res.writeHead(404);
      res.end("missing");
      return;
    }
    res.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" });
    res.end(readFileSync(file));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

/** Minimal client-to-server text WebSocket for Chrome CDP (ws:// only). */
function openWs(urlString) {
  const url = new URL(urlString);
  if (url.protocol !== "ws:") throw new Error(`unsupported websocket URL ${url.protocol}`);
  const key = randomBytes(16).toString("base64");
  const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
  const socket = connect({ host: url.hostname, port: Number(url.port || 80) });
  const listeners = { message: [], open: [], error: [], close: [] };
  let buf = Buffer.alloc(0);
  let opened = false;

  const emit = (kind, arg) => {
    for (const fn of listeners[kind]) fn(arg);
  };

  const writeFrame = (opcode, payload) => {
    const mask = randomBytes(4);
    const len = payload.length;
    let header;
    if (len < 126) header = Buffer.from([0x80 | opcode, 0x80 | len]);
    else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i % 4];
    socket.write(Buffer.concat([header, mask, masked]));
  };

  const pump = () => {
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + len) return;
      const mask = masked ? buf.subarray(offset, offset + 4) : null;
      offset += maskLen;
      const data = Buffer.from(buf.subarray(offset, offset + len));
      if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
      buf = buf.subarray(offset + len);
      if (opcode === 0x1) emit("message", { data: data.toString("utf8") });
      else if (opcode === 0x8) {
        socket.end();
        emit("close");
      } else if (opcode === 0x9) writeFrame(0xa, data);
    }
  };

  socket.once("connect", () => {
    socket.write(
      `GET ${url.pathname}${url.search} HTTP/1.1\r\nHost: ${url.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
    );
  });

  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (!opened) {
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) return;
      const head = buf.subarray(0, end).toString("utf8");
      buf = buf.subarray(end + 4);
      const acceptHeader = head.split("\r\n").find((line) => line.toLowerCase().startsWith("sec-websocket-accept:"));
      const got = acceptHeader ? acceptHeader.slice(acceptHeader.indexOf(":") + 1).trim() : "";
      if (!/^HTTP\/1\.1 101\b/i.test(head) || got !== accept) {
        const err = new Error(`websocket upgrade failed: ${head.split("\r\n")[0]}`);
        emit("error", err);
        socket.destroy(err);
        return;
      }
      opened = true;
      emit("open");
    }
    pump();
  });

  socket.on("error", (err) => emit("error", err));
  socket.on("close", () => emit("close"));

  return {
    send(text) { writeFrame(0x1, Buffer.from(String(text), "utf8")); },
    close() { socket.end(); },
    addEventListener(type, fn) { if (listeners[type]) listeners[type].push(fn); }
  };
}

function cdp(ws, method, params = {}) {
  const id = cdp.next++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 20000);
    cdp.wait.set(id, { resolve, reject, timer });
    ws.send(JSON.stringify({ id, method, params }));
  });
}
cdp.next = 1;
cdp.wait = new Map();

async function waitForDebugPort(chrome, preferred) {
  const deadline = Date.now() + 25000;
  let stderr = "";
  chrome.stderr.on("data", (buf) => {
    stderr += String(buf);
  });
  while (Date.now() < deadline) {
    const fromLog = stderr.match(/DevTools listening on .*?:(\d+)/i) || stderr.match(/127\.0\.0\.1:(\d+)/);
    const candidates = [preferred, fromLog ? Number(fromLog[1]) : null].filter(Boolean);
    for (const p of candidates) {
      try {
        const res = await fetch(`http://127.0.0.1:${p}/json/version`, { signal: AbortSignal.timeout(800) });
        if (res.ok) return p;
      } catch { /* not ready yet */ }
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Chrome did not open a debug port${stderr ? `: ${stderr.slice(0, 240).replace(/\s+/g, " ")}` : ""}`);
}

async function launchChrome(bin) {
  const profile = mkdtempSync(join(tmpdir(), "vs-chrome-"));
  // Fixed port + poll /json/version. Parsing stderr alone flakes under matrix load.
  const preferred = 19222 + Math.floor(Math.random() * 1000);
  const chrome = spawn(bin, [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--remote-debugging-port=${preferred}`,
    `--user-data-dir=${profile}`
  ], { stdio: ["ignore", "ignore", "pipe"] });
  try {
    const debugPort = await waitForDebugPort(chrome, preferred);
    return { chrome, profile, debugPort };
  } catch (err) {
    chrome.kill();
    try { rmSync(profile, { recursive: true, force: true }); } catch { /* ignore */ }
    throw err;
  }
}

test("docs pages do not scroll sideways at 360, 768 and 1280", { skip: !chromePath() && !process.env.VS_REQUIRE_CHROME }, async (t) => {
  const bin = chromePath();
  assert.ok(bin, "Chrome is required");
  const build = spawnSync(process.execPath, ["site/build.mjs"], { cwd: root, encoding: "utf8" });
  assert.equal(build.status, 0, build.stderr);
  const server = await serve(join(root, "site/dist"));
  const port = server.address().port;
  let launched;
  try {
    let lastErr;
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        launched = await launchChrome(bin);
        lastErr = null;
        break;
      } catch (err) {
        lastErr = err;
        await new Promise((r) => setTimeout(r, 500 * attempt));
      }
    }
    if (!launched) {
      if (process.env.VS_REQUIRE_CHROME) throw lastErr;
      t.skip(`Chrome debug port unavailable after retries: ${lastErr?.message ?? lastErr}`);
      return;
    }
    const { chrome, debugPort } = launched;
    const created = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(`http://127.0.0.1:${port}/`)}`, { method: "PUT" });
    const body = await created.text();
    let page;
    try { page = JSON.parse(body); } catch { throw new Error(`Chrome /json/new returned ${created.status}: ${body.slice(0, 180)}`); }
    const ws = openWs(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve);
      ws.addEventListener("error", reject);
    });
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);
      const pending = cdp.wait.get(msg.id);
      if (pending) {
        cdp.wait.delete(msg.id);
        clearTimeout(pending.timer);
        if (msg.error) pending.reject(new Error(String(msg.error.message)));
        else pending.resolve(msg.result);
      }
    });
    await cdp(ws, "Page.enable");
    await cdp(ws, "Runtime.enable");
    for (const width of WIDTHS) {
      await cdp(ws, "Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: width < 768 });
      await cdp(ws, "Page.navigate", { url: `http://127.0.0.1:${port}/` });
      await new Promise((r) => setTimeout(r, 800));
      const measured = await cdp(ws, "Runtime.evaluate", {
        expression: "document.documentElement.scrollWidth + ',' + document.documentElement.clientWidth",
        returnByValue: true
      });
      const [scroll, client] = String(measured.result.value).split(",").map(Number);
      assert.ok(scroll <= client + 1, `${width}px scrolls sideways: scrollWidth ${scroll} clientWidth ${client}`);
      const shot = await cdp(ws, "Page.captureScreenshot", { format: "png" });
      const png = Buffer.from(shot.data, "base64");
      assert.ok(png.length > 2000, `${width}px screenshot is empty`);
      assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
    }
    ws.close();
  } finally {
    if (launched) {
      launched.chrome.kill();
      await new Promise((r) => setTimeout(r, 300));
      try { rmSync(launched.profile, { recursive: true, force: true }); } catch { /* Chrome can still hold the profile directory. */ }
    }
    server.close();
  }
});
