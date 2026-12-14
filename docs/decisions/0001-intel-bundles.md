# 0001. Offline intel bundles

Status: accepted, 2026-12-02. Applies from the release after 0.13.0.

## Context

VigilSutra matches dependencies against advisories that are shipped inside the package. The data ages between releases. Users in air-gapped or regulated networks cannot fetch fresh data from the scanner, and the scanner must never make a network request: `src/` imports no network or process module, and `doctor --prove-offline` checks it.

## Decision

1. **The scanner stays offline.** There is no sync, watch or notify command. Data is fetched by the user with their own tools, then handed to VigilSutra as a file.
2. **One file format, the intel bundle.** A gzipped tar holding `manifest.json`, `manifest.sig` and data files such as `advisories/<ecosystem>.json.gz`.
3. **The manifest is signed.** The signature is Ed25519 over the exact bytes of `manifest.json`. The manifest lists every file with its SHA-256 and size, the key id, the date, schema number 1, and each data source with its licence and attribution.
4. **Verification order.** Safe file names, then the signature with a trusted key, then the schema, then the date, then every hash and size, then that no file is missing from the list. Nothing in the manifest is believed before the signature passes. A bundle with an unlisted extra file is refused.
5. **Trust.** Keys shipped in `intel/trusted-keys.json` (the maintainer key `3c4618b64d3a53ae`, valid until 2028-12-31) and keys the user adds with `intel trust <key.pem>`. A key may carry a `notAfter` date. An unknown key is never trusted automatically.
6. **Installation.** `intel import` copies the bundle into the intel folder (`VIGILSUTRA_INTEL_DIR`, or the user data folder). It is checked again on every audit, so a file changed afterwards is ignored with a note. An older bundle than the installed one is refused unless `--allow-older`.
7. **Freshness.** `audit --max-intel-age 72h` exits 3 when the data in use is older than the limit. `--no-intel` uses the shipped snapshot. The result records which source was used (`intel.source`, `intel.generatedAt`).
8. **Compatibility.** A different schema number is refused with an upgrade message. New files in a bundle need a new schema only if old versions would misread them; unknown file names are ignored by readers that do not use them.

## Not decided here

- Key rotation: ship the new key in a release, keep the old key until its `notAfter` date.
- Data other than advisories (known-exploited lists, scores, end-of-life dates): they will be new file names in the same format and need their own source review and licence check first.
- A public bundle feed. None exists. Whoever builds bundles chooses where to publish them.

## Consequences

- The tool is useful with no network at all, and the offline guarantee is unchanged.
- Whoever signs bundles holds a private key; losing it means shipping a new trusted key.
- A bundle is only as good as the data put into it. The signature proves who made it and that it is unchanged, not that the data is right.
- Related decision in a sibling product: [PramanaSutra AI ADR 0001, offline intel boundary](https://github.com/shahvatsalofficial/pramanasutra-ai/blob/main/docs/decisions/0001-intel-offline-boundary.md). PramanaSutra reads a bundle file and checks an Ed25519 signature you supply, and has no sync command. It is a separate bundle format and not Sigstore. This link records the relationship. It does not make the two formats interchangeable.
