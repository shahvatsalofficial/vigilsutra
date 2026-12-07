/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// Builds and signs an intel bundle: a gzipped tar with manifest.json, manifest.sig and the data files.
// Used by scripts/build-intel.mjs and by the tests. Only Node's own modules are used.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { gzipSync } from "node:zlib";

const SCHEMA = 1;

/** The key id VigilSutra shows and looks up: the start of the SHA-256 of the DER public key. */
export function keyIdOf(privateKeyPem) {
  const der = createPublicKey(createPrivateKey(privateKeyPem)).export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex").slice(0, 16);
}

function tarEntry(name, data, time) {
  if (Buffer.byteLength(name) > 99) throw new Error(`file name too long for a bundle: ${name}`);
  const head = Buffer.alloc(512);
  head.write(name, 0);
  head.write("0000644\0", 100);
  head.write("0000000\0", 108);
  head.write("0000000\0", 116);
  head.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
  head.write(`${time.toString(8).padStart(11, "0")}\0`, 136);
  head.write("        ", 148);
  head.write("0", 156);
  head.write("ustar\0", 257);
  head.write("00", 263);
  let sum = 0;
  for (const byte of head) sum += byte;
  head.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
  const pad = (512 - (data.length % 512)) % 512;
  return Buffer.concat([head, data, Buffer.alloc(pad)]);
}

/**
 * @param {{ files: Map<string, Buffer>, sources: { name: string, version?: string, license: string, attribution?: string }[], generatedAt: string, privateKey: string, schema?: number }} input
 * Files are written in sorted order with fixed times, so the same input gives the same bytes.
 */
export function packBundle({ files, sources, generatedAt, privateKey, schema = SCHEMA }) {
  const time = Math.floor(Date.parse(generatedAt) / 1000);
  if (!Number.isFinite(time)) throw new Error("generatedAt is not a date");
  const names = [...files.keys()].sort();
  const manifest = {
    schema,
    generatedAt,
    keyId: keyIdOf(privateKey),
    sources,
    files: names.map((path) => ({ path, sha256: createHash("sha256").update(files.get(path)).digest("hex"), bytes: files.get(path).length }))
  };
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  const signature = sign(null, manifestBytes, createPrivateKey(privateKey));
  const parts = [tarEntry("manifest.json", manifestBytes, time), tarEntry("manifest.sig", signature, time), ...names.map((n) => tarEntry(n, files.get(n), time))];
  return gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]), { level: 9 });
}
