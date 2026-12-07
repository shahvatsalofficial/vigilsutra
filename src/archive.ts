/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { gunzipSync, inflateRawSync } from "node:zlib";

export interface ArchiveEntry {
  path: string;
  size: number;
  /** Absent when the entry is larger than the limit and was not unpacked. */
  data?: Buffer;
}

/** Limits that keep a small archive from using unbounded memory. Nothing is ever written to disk. */
const MAX_TOTAL = 256 * 1024 * 1024;
const MAX_ENTRIES = 100_000;

/** The files of a zip (including a wheel) or a tar, gzipped or not (an npm tarball or a Python sdist). */
export function readArchive(buf: Buffer, maxEntry: number): ArchiveEntry[] {
  if (buf.length > 4 && buf.readUInt32LE(0) === 0x04034b50) return readZip(buf, maxEntry);
  const tar = buf[0] === 0x1f && buf[1] === 0x8b ? gunzipSync(buf, { maxOutputLength: MAX_TOTAL }) : buf;
  if (tar.length < 512 || tar.toString("latin1", 257, 262) !== "ustar") throw new Error("not a zip, tar or tar.gz archive");
  return readTar(tar, maxEntry);
}

const text = (b: Buffer): string => b.toString("utf8").replace(/\0[\s\S]*$/, "");

function readTar(buf: Buffer, maxEntry: number): ArchiveEntry[] {
  const out: ArchiveEntry[] = [];
  let longName: string | undefined;
  for (let at = 0; at + 512 <= buf.length; ) {
    const head = buf.subarray(at, at + 512);
    if (head[0] === 0) break;
    const size = parseInt(text(head.subarray(124, 136)).trim() || "0", 8);
    if (!Number.isSafeInteger(size) || size < 0 || at + 512 + size > buf.length) throw new Error("damaged tar archive");
    const body = buf.subarray(at + 512, at + 512 + size);
    const type = String.fromCharCode(head[156]);
    at += 512 + Math.ceil(size / 512) * 512;
    // Long names arrive as an extra entry: pax `path=` records or the GNU `L` type.
    if (type === "x") longName = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString("utf8"))?.[1] ?? longName;
    else if (type === "L") longName = text(body);
    else if (type === "0" || type === "\0") {
      const prefix = text(head.subarray(345, 500));
      const path = longName ?? (prefix ? `${prefix}/` : "") + text(head.subarray(0, 100));
      longName = undefined;
      if (out.length >= MAX_ENTRIES) throw new Error("the archive has too many entries");
      out.push({ path, size, ...(size <= maxEntry ? { data: body } : {}) });
    } else if (type !== "g") longName = undefined;
  }
  return out;
}

function readZip(buf: Buffer, maxEntry: number): ArchiveEntry[] {
  let end = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new Error("damaged zip archive");
  const count = buf.readUInt16LE(end + 10);
  const out: ArchiveEntry[] = [];
  let total = 0;
  let p = buf.readUInt32LE(end + 16);
  // shortcut: zip64 (over 65,535 entries or 4 GiB) is refused; wheels are far smaller.
  if (count === 0xffff || p === 0xffffffff) throw new Error("zip64 archives are not read");
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error("damaged zip archive");
    const method = buf.readUInt16LE(p + 10);
    const packed = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLength = buf.readUInt16LE(p + 28);
    const local = buf.readUInt32LE(p + 42);
    const path = buf.toString("utf8", p + 46, p + 46 + nameLength);
    p += 46 + nameLength + buf.readUInt16LE(p + 30) + buf.readUInt16LE(p + 32);
    if (path.endsWith("/")) continue;
    if (local + 30 > buf.length) throw new Error("damaged zip archive");
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    if (start + packed > buf.length) throw new Error("damaged zip archive");
    let data: Buffer | undefined;
    if (size <= maxEntry && (method === 0 || method === 8)) {
      const raw = buf.subarray(start, start + packed);
      // The stated size is not trusted: inflating stops at the limit.
      data = method === 0 ? raw : inflateRawSync(raw, { maxOutputLength: maxEntry });
      total += data.length;
      if (total > MAX_TOTAL) throw new Error("the archive unpacks to more than 256 MB");
    }
    out.push({ path, size, ...(data ? { data } : {}) });
  }
  return out;
}
