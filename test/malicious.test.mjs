import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { packBundle } from "../scripts/intel-pack.mjs";
import { parseCampaigns } from "../scripts/intel-sources.mjs";
import { advisoriesOf, campaignsOf, keyId, readBundle } from "../dist/intel.js";
import { packageMatches, packageNote } from "../dist/dependency-findings.js";
import { exceeds } from "../dist/engine.js";

const component = (name, version, extra = {}) => ({ ecosystem: "npm", name, version, path: "package-lock.json", ...extra });
const campaign = { id: "t-1", name: "Test campaign", reference: "https://example.com/r", packages: [{ ecosystem: "npm", name: "Worm", versions: ["2.0.0"] }] };

test("a malicious-package report is critical, even for a development dependency", () => {
  const db = new Map([["npm\0evil", [{ id: "MAL-2030-1", introduced: "1.0.0", lastAffected: "1.0.0", severity: "medium" }]]]);
  const [match] = packageMatches([component("evil", "1.0.0", { scope: "excluded" })], db);
  assert.equal(match.severity, "critical");
  assert.equal(match.info.malicious, true);
  assert.equal(match.info.advisories[0].severity, "critical");
  assert.match(packageNote(match), /Reported as malicious/);
  const result = { findings: [{ severity: match.severity, ruleId: "VS-SUPPLY-004", dependency: match.info }] };
  assert.equal(exceeds(result, "high", true), true);
});

test("campaign entries in a bundle match only the versions they name", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ type: "spki", format: "pem" });
  const buffer = packBundle({ files: new Map([["campaigns.json", Buffer.from(JSON.stringify({ campaigns: [campaign, { id: "no packages" }] }))]]), sources: [{ name: "Test", license: "MIT" }], generatedAt: new Date(Date.now() - 1000).toISOString(), privateKey: privateKey.export({ type: "pkcs8", format: "pem" }) });
  const bundle = readBundle(buffer, [{ id: keyId(pub), publicKey: pub }]);
  assert.deepEqual(campaignsOf(bundle).map((c) => c.id), ["t-1"]);
  const found = packageMatches([component("worm", "2.0.0"), component("worm", "2.0.1"), component("worm", "1.9.9")], advisoriesOf(bundle));
  assert.deepEqual(found.map((m) => [m.component.version, m.info.ids, m.severity]), [["2.0.0", ["CAMPAIGN-t-1"], "critical"]]);
});

test("the maintained campaign file is valid, and a bad entry stops the job", () => {
  assert.ok(parseCampaigns(readFileSync("campaigns/campaigns.json", "utf8")).campaigns);
  assert.equal(parseCampaigns(JSON.stringify({ campaigns: [campaign] })).campaigns.length, 1);
  for (const bad of [{ ...campaign, reference: undefined }, { ...campaign, packages: [] }, { ...campaign, packages: [{ ecosystem: "npm", name: "x", versions: ["*"] }] }, { ...campaign, id: "a b" }]) {
    assert.throws(() => parseCampaigns(JSON.stringify({ campaigns: [bad] })), /campaign/);
  }
  assert.throws(() => parseCampaigns(JSON.stringify({ campaigns: [campaign, campaign] })), /unique/);
});
