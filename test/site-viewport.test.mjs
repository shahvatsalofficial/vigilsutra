/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Renders the built docs site in Chrome at 360, 768 and 1280 and fails on horizontal page scroll.
// Skips when Chrome is not installed, unless VS_REQUIRE_CHROME=1.

import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

const root = join(import.meta.dirname, "..");
const WIDTHS = [360, 768, 1280];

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

test("docs pages do not scroll sideways at 360, 768 and 1280", { skip: !chromePath() && !process.env.VS_REQUIRE_CHROME }, async () => {
  const bin = chromePath();
  assert.ok(bin, "Chrome is required");
  // Node 20 needs `node --experimental-websocket`. Node 22+ has WebSocket built in.
  assert.equal(typeof WebSocket, "function", "WebSocket is required; run with node --experimental-websocket on Node 20");
  const build = spawnSync(process.execPath, ["site/build.mjs"], { cwd: root, encoding: "utf8" });
  assert.equal(build.status, 0, build.stderr);
  const server = await serve(join(root, "site/dist"));
  const port = server.address().port;
  const profile = mkdtempSync(join(tmpdir(), "vs-chrome-"));
  const chrome = spawn(bin, ["--headless=new", "--disable-gpu", "--remote-debugging-port=0", `--user-data-dir=${profile}`], { stdio: ["ignore", "ignore", "pipe"] });
  let debugPort = 0;
  try {
    debugPort = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Chrome did not open a debug port")), 20000);
      chrome.stderr.on("data", (buf) => {
        const m = String(buf).match(/127\.0\.0\.1:(\d+)/);
        if (m) {
          clearTimeout(timer);
          resolve(Number(m[1]));
        }
      });
    });
    const created = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(`http://127.0.0.1:${port}/`)}`, { method: "PUT" });
    const body = await created.text();
    let page;
    try { page = JSON.parse(body); } catch { throw new Error(`Chrome /json/new returned ${created.status}: ${body.slice(0, 180)}`); }
    const ws = new WebSocket(page.webSocketDebuggerUrl);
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
    chrome.kill();
    server.close();
    await new Promise((r) => setTimeout(r, 300));
    try { rmSync(profile, { recursive: true, force: true }); } catch { /* Chrome can still hold the profile directory. */ }
  }
});
