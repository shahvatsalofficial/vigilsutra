/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Used by `vigilsutra doctor --prove-offline`. Kept outside src/, which never imports these modules.
// It replaces Node's network and process functions with ones that record the call and refuse it.
import childProcess from "node:child_process";
import dgram from "node:dgram";
import dns from "node:dns";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";

/** Runs `work` with the network and subprocesses blocked, and returns every attempt with where it came from. */
export async function prove(work) {
  const attempts = [];
  const restore = [];
  const block = (target, name, label) => {
    const real = target[name];
    if (typeof real !== "function") return;
    target[name] = () => {
      const from = new Error().stack.split("\n").slice(2, 5).map((l) => l.trim()).join(" < ");
      attempts.push({ call: label, from });
      throw new Error(`blocked: ${label}`);
    };
    restore.push(() => (target[name] = real));
  };
  block(net.Socket.prototype, "connect", "net.Socket.connect");
  block(net, "connect", "net.connect");
  block(net, "createConnection", "net.createConnection");
  block(net.Server.prototype, "listen", "net.Server.listen");
  block(dgram, "createSocket", "dgram.createSocket");
  for (const name of ["lookup", "resolve", "resolve4", "resolve6"]) {
    block(dns, name, `dns.${name}`);
    block(dns.promises, name, `dns.promises.${name}`);
  }
  for (const name of ["spawn", "exec", "execFile", "fork", "spawnSync", "execSync", "execFileSync"]) block(childProcess, name, `child_process.${name}`);
  for (const name of ["fetch", "WebSocket"]) block(globalThis, name, name);
  syncBuiltinESMExports();
  try {
    // A block that does not work would prove nothing, so try it first.
    try {
      await globalThis.fetch("http://example.invalid");
    } catch {
      /* expected */
    }
    if (attempts.length !== 1) throw new Error("the network block did not take effect");
    attempts.length = 0;
    await work();
  } finally {
    for (const undo of restore) undo();
    syncBuiltinESMExports();
  }
  return attempts;
}
