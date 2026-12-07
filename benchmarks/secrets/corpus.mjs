/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

// A synthetic secret-detection corpus. It is built when the benchmark runs, from a seed, so the repository
// never contains a token-shaped string and every run of one seed gives the same files.
//
// Positives are made-up values in the documented shape of real credentials. They are not valid: nobody issued them.
// Negatives are look-alikes that a good scanner should leave alone: placeholders, hashes, ids, references to a
// secret store. One sample is one small file with one candidate line, labelled in the manifest.

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HEX = "0123456789abcdef";
const URLSAFE = ALNUM + "_-";
const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const make = (r, alphabet, n) => Array.from({ length: n }, () => alphabet[Math.floor(r() * alphabet.length)]).join("");
const digits = (r, n) => make(r, "0123456789", n);

/** Credential shapes: name, generator. */
const POSITIVE = [
  ["aws-access-key-id", (r) => `AKIA${make(r, B32, 16)}`],
  ["github-token", (r) => `ghp_${make(r, ALNUM, 36)}`],
  ["github-fine-grained", (r) => `github_pat_${make(r, ALNUM, 22)}_${make(r, ALNUM, 59)}`],
  ["slack-bot-token", (r) => `xoxb-${digits(r, 11)}-${digits(r, 12)}-${make(r, ALNUM, 24)}`],
  ["stripe-live-key", (r) => `sk_live_${make(r, ALNUM, 24)}`],
  ["google-api-key", (r) => `AIza${make(r, URLSAFE, 35)}`],
  ["openai-key", (r) => `sk-proj-${make(r, URLSAFE, 48)}`],
  ["anthropic-key", (r) => `sk-ant-api03-${make(r, URLSAFE, 40)}`],
  ["npm-token", (r) => `npm_${make(r, ALNUM, 36)}`],
  ["sendgrid-key", (r) => `SG.${make(r, URLSAFE, 22)}.${make(r, URLSAFE, 43)}`],
  ["twilio-key", (r) => `SK${make(r, HEX, 32)}`],
  ["digitalocean-token", (r) => `dop_v1_${make(r, HEX, 64)}`],
  ["pypi-token", (r) => `pypi-AgEIcHlwaS5vcmc${make(r, URLSAFE, 60)}`],
  ["shopify-token", (r) => `shpat_${make(r, HEX, 32)}`],
  ["huggingface-token", (r) => `hf_${make(r, LETTERS, 34)}`],
  ["telegram-bot-token", (r) => `${digits(r, 9)}:AA${make(r, URLSAFE, 33)}`],
  ["private-key", (r) => `-----BEGIN RSA PRIVATE KEY-----\\n${make(r, ALNUM, 64)}\\n${make(r, ALNUM, 64)}\\n-----END RSA PRIVATE KEY-----`],
  ["database-url-password", (r) => `postgres://app:${make(r, ALNUM, 14)}@db.internal.example:5432/app`]
];

/** Look-alikes that are not secrets. Each is a line of text (without the name it is assigned to). */
const NEGATIVE = [
  ["aws-documented-example", () => "AKIAIOSFODNN7EXAMPLE"],
  ["github-token-placeholder", () => `ghp_${"x".repeat(36)}`],
  ["stripe-placeholder", () => `sk_live_${"x".repeat(24)}`],
  ["google-key-placeholder", () => `AIza${"X".repeat(35)}`],
  ["angle-bracket-placeholder", () => "<your-api-key-here>"],
  ["changeme", () => "changeme"],
  ["masked", () => "********"],
  ["template-variable", () => "${API_TOKEN}"],
  ["github-actions-secret", () => "${{ secrets.GITHUB_TOKEN }}"],
  ["environment-lookup", () => "process.env.API_TOKEN"],
  ["sha256-hash", (r) => make(r, HEX, 64)],
  ["git-commit-sha", (r) => make(r, HEX, 40)],
  ["md5-checksum", (r) => make(r, HEX, 32)],
  ["uuid", (r) => `${make(r, HEX, 8)}-${make(r, HEX, 4)}-4${make(r, HEX, 3)}-a${make(r, HEX, 3)}-${make(r, HEX, 12)}`],
  ["npm-integrity", (r) => `sha512-${make(r, ALNUM, 86)}==`],
  ["long-identifier", () => "thisIsAVeryLongCamelCaseIdentifierNameThatIsNotASecret1234567890"],
  ["url-without-credentials", () => "postgres://localhost:5432/app"],
  ["public-key-id", (r) => `pk_test_${make(r, ALNUM, 24)}`],
  ["plain-sentence", () => "Please enter your password to continue"],
  ["version-string", () => "1.2.3-beta.4+build.20241201"]
];

const NEUTRAL_KINDS = new Set(["sha256-hash", "git-commit-sha", "md5-checksum", "uuid", "npm-integrity", "long-identifier", "version-string"]);

/** How a value is placed in a file. `name` is the variable name used for secrets and look-alikes alike. */
const CONTEXTS = [
  ["js", (v, name) => `export const ${name} = "${v}";\n`],
  ["py", (v, name) => `${name.toUpperCase()} = "${v}"\n`],
  ["env", (v, name) => `${name.toUpperCase()}=${v}\n`],
  ["yml", (v, name) => `${name}: "${v}"\n`],
  ["json", (v, name) => `{ "${name}": "${v}" }\n`]
];
const NAMES = ["token", "apiKey", "secret", "credentials", "authToken", "serviceKey"];
// Hashes, ids and identifiers are stored under names that do not claim to be a secret, as in real code.
const NEUTRAL = ["checksum", "revision", "buildId", "digest", "fileHash", "requestId"];

/**
 * @param {number} seed
 * @param {number} perKind how many files per credential shape and per look-alike
 * @returns {{file: string, text: string, secret: boolean, kind: string}[]}
 */
export function buildCorpus(seed = 1, perKind = 3) {
  const r = rng(seed);
  const samples = [];
  let n = 0;
  const add = (kind, secret, value, neutral = false) => {
    const [ext, wrap] = CONTEXTS[n % CONTEXTS.length];
    const list = secret || !neutral ? NAMES : NEUTRAL;
    const name = list[Math.floor(r() * list.length)];
    const file = `${secret ? "p" : "n"}${String(++n).padStart(3, "0")}.${ext}`;
    samples.push({ file, text: wrap(value, name), secret, kind });
  };
  for (const [kind, gen] of POSITIVE) for (let i = 0; i < perKind; i++) add(kind, true, gen(r));
  for (const [kind, gen] of NEGATIVE) for (let i = 0; i < perKind; i++) add(kind, false, gen(r), NEUTRAL_KINDS.has(kind));
  return samples;
}
