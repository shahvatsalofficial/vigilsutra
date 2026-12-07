/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// The part of JSON Schema draft-07 that the CycloneDX 1.6 schemas use, so no validator package is needed.
// An unknown keyword is an error: a check that is silently skipped would prove nothing.
import { readFileSync } from "node:fs";

const NOTES = new Set(["$schema", "$id", "$comment", "title", "description", "default", "examples", "definitions", "deprecated", "meta:enum", "format"]);
const CHECKS = new Set(["$ref", "type", "required", "properties", "additionalProperties", "items", "additionalItems", "enum", "const", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems", "uniqueItems", "allOf", "anyOf", "oneOf", "if", "then"]);

export function validate(value, file) {
  const docs = new Map();
  const load = (name) => docs.get(name) ?? docs.set(name, JSON.parse(readFileSync(new URL(`schemas/${name}`, import.meta.url), "utf8"))).get(name);
  const typeOf = (v) => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
  const check = (v, s, doc, at, out) => {
    if (s === true) return;
    if (s === false) return void out.push(`${at}: not allowed`);
    for (const k of Object.keys(s)) if (!CHECKS.has(k) && !NOTES.has(k)) throw new Error(`unsupported schema keyword ${k}`);
    if (s.$ref) {
      const [name, pointer = ""] = s.$ref.split("#");
      const target = name || doc;
      const found = pointer.split("/").filter(Boolean).reduce((o, key) => o[key], load(target));
      return check(v, found, target, at, out);
    }
    const t = typeOf(v);
    const bad = (why) => out.push(`${at}: ${why}`);
    if (s.type && ![].concat(s.type).some((x) => x === t || (x === "integer" && Number.isInteger(v)))) return void bad(`expected ${s.type}, got ${t}`);
    if (s.enum && !s.enum.includes(v)) bad(`${JSON.stringify(v)} is not an allowed value`);
    if ("const" in s && v !== s.const) bad(`must be ${JSON.stringify(s.const)}`);
    if (t === "string") {
      if (s.pattern && !new RegExp(s.pattern, "u").test(v)) bad(`does not match ${s.pattern}`);
      if (s.minLength !== undefined && [...v].length < s.minLength) bad("too short");
      if (s.maxLength !== undefined && [...v].length > s.maxLength) bad("too long");
    }
    if (t === "number") {
      if (s.minimum !== undefined && v < s.minimum) bad("below minimum");
      if (s.maximum !== undefined && v > s.maximum) bad("above maximum");
    }
    if (t === "array") {
      if (s.minItems !== undefined && v.length < s.minItems) bad("too few items");
      if (s.maxItems !== undefined && v.length > s.maxItems) bad("too many items");
      if (s.uniqueItems && new Set(v.map((x) => JSON.stringify(x))).size !== v.length) bad("items repeat");
      v.forEach((x, i) => {
        const item = Array.isArray(s.items) ? (s.items[i] ?? s.additionalItems) : s.items;
        if (item !== undefined) check(x, item, doc, `${at}/${i}`, out);
      });
    }
    if (t === "object") {
      for (const k of s.required ?? []) if (!(k in v)) bad(`missing ${k}`);
      for (const [k, x] of Object.entries(v)) {
        if (s.properties && Object.hasOwn(s.properties, k)) check(x, s.properties[k], doc, `${at}/${k}`, out);
        else if (s.additionalProperties !== undefined) check(x, s.additionalProperties, doc, `${at}/${k}`, out);
      }
    }
    const passes = (sub) => {
      const own = [];
      check(v, sub, doc, at, own);
      return own.length === 0;
    };
    for (const sub of s.allOf ?? []) check(v, sub, doc, at, out);
    if (s.anyOf && !s.anyOf.some(passes)) bad("matches none of anyOf");
    if (s.oneOf && s.oneOf.filter(passes).length !== 1) bad("must match exactly one of oneOf");
    if (s.if && s.then && passes(s.if)) check(v, s.then, doc, at, out);
  };
  const errors = [];
  check(value, load(file), file, "", errors);
  return errors;
}
