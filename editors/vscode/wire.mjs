/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/** LSP header framing. No editor API and no network. */

const MAX = 8 * 1024 * 1024;

export function frame(message) {
  const text = JSON.stringify(message);
  return `Content-Length: ${Buffer.byteLength(text)}\r\n\r\n${text}`;
}

export function createReader(onMessage) {
  let buffer = Buffer.alloc(0);
  return (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.from(chunk)]);
    for (;;) {
      const end = buffer.indexOf("\r\n\r\n");
      if (end < 0) return;
      const length = Number(/content-length: *(\d+)/i.exec(buffer.toString("latin1", 0, end))?.[1]);
      if (!Number.isInteger(length) || length < 0 || length > MAX) {
        buffer = Buffer.alloc(0);
        return;
      }
      if (buffer.length < end + 4 + length) return;
      const body = buffer.toString("utf8", end + 4, end + 4 + length);
      buffer = buffer.subarray(end + 4 + length);
      try {
        onMessage(JSON.parse(body));
      } catch {
        /* a bad frame is dropped */
      }
    }
  };
}
