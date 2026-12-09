/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import test from "node:test";
import assert from "node:assert/strict";
import { benchmark, markdown, parseGitleaks, parseTrufflehog, parseDetectSecrets, parseKingfisher, score } from "../benchmarks/secrets/run.mjs";
import { buildCorpus } from "../benchmarks/secrets/corpus.mjs";

test("corpus is deterministic per seed and has both classes", () => {
  const a = buildCorpus(1), b = buildCorpus(1), c = buildCorpus(2);
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, c);
  assert.ok(a.some((s) => s.secret) && a.some((s) => !s.secret));
  assert.equal(new Set(a.map((s) => s.file)).size, a.length);
});

test("VigilSutra keeps high recall and precision on the corpus", () => {
  const r = benchmark({ date: "2026-01-01" });
  const row = r.rows.find((x) => x.tool === "VigilSutra");
  assert.equal(row.status, "ok");
  assert.ok(row.recall >= 0.95, `recall ${row.recall}, missed ${row.missedKinds}`);
  assert.ok(row.precision >= 0.95, `precision ${row.precision}, false alarms ${row.falseAlarmKinds}`);
  assert.match(markdown(r), /Secret detection benchmark/);
});

test("scoring counts files and names the kinds", () => {
  const s = [
    { file: "p1", secret: true, kind: "a" },
    { file: "p2", secret: true, kind: "b" },
    { file: "n1", secret: false, kind: "c" },
    { file: "n2", secret: false, kind: "d" }
  ];
  const r = score(s, new Set(["p1", "n1"]));
  assert.deepEqual([r.tp, r.fn, r.fp, r.tn], [1, 1, 1, 1]);
  assert.deepEqual(r.missedKinds, ["b"]);
  assert.deepEqual(r.falseAlarmKinds, ["c"]);
});

test("other scanners' reports are read", () => {
  assert.deepEqual([...parseGitleaks('[{"File":"/x/p001.js"}]')], ["p001.js"]);
  assert.deepEqual([...parseGitleaks("")], []);
  assert.deepEqual([...parseTrufflehog('log line\n{"SourceMetadata":{"Data":{"Filesystem":{"file":"C:\\\\x\\\\p002.env"}}}}')], ["p002.env"]);
  assert.deepEqual([...parseDetectSecrets('{"results":{"a/p3.yml":[{}],"a/n4.json":[]}}')], ["p3.yml"]);
  assert.deepEqual([...parseKingfisher('{"findings":[{"path":"C:\\\\x\\\\p004.env"}]}')], ["p004.env"]);
  assert.deepEqual([...parseKingfisher('{"finding":{"location":{"file":"p005.toml"}}}\nnot json')], ["p005.toml"]);
  assert.deepEqual([...parseKingfisher("")], []);
});
