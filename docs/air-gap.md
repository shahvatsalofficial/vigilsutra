# Using VigilSutra on a machine with no network

The maintainers publish a signed bundle every hour: see [the hourly intel bundle](intel-pipeline.md). The steps below are for building your own.

VigilSutra never downloads anything. To refresh its advisory data on a machine that cannot reach the internet, move a signed intel bundle onto it.

1. **On a machine with a network**, build or download a bundle from someone you trust. To build your own from a snapshot you made with `scripts/build-advisories.mjs`:

   ```sh
   node scripts/build-intel.mjs --out intel-2026-12-02.tar.gz --key signing-key.pem \
     --advisories advisories/db.json.gz --source "OSV|2026-12-02|CC-BY-4.0|osv.dev"
   ```

   Keep `signing-key.pem` private. Share only the public key.
2. **Copy** the bundle (and the public key, once) to the offline machine.
3. **Trust the key, once:** `vigilsutra intel trust signing-key.pub.pem`. Only trust a key you got from a source you trust.
4. **Check and install:** `vigilsutra intel verify intel-2026-12-02.tar.gz`, then `vigilsutra intel import intel-2026-12-02.tar.gz`.
5. **Audit as usual.** The report says whether a bundle or the shipped snapshot was used. Require fresh data in CI with `--max-intel-age 7d` (exit 3 when older).
6. **Pass it on:** `vigilsutra intel export copy.tar.gz` gives the installed bundle to the next machine.

A bundle that was changed, signed by an unknown key, dated in the future, or older than the installed one is refused. See [decision 0001](decisions/0001-intel-bundles.md).
