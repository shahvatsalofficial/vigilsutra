# The intel bundle

The `intel` workflow (`.github/workflows/intel.yml`) builds a signed intel bundle from public data and publishes it at least once an hour when the schedule runs. The audit command never contacts anything. The GitHub Action downloads the published files, checks them, and imports them before the scan. A local command still uses an imported bundle, or the snapshot shipped in the package.

## What users do

1. Download `intel-latest.tar.gz` and `intel-latest.tar.gz.sha256` from the [`intel-latest` release](https://github.com/shahvatsalofficial/vigilsutra/releases/tag/intel-latest), or the same files from the `intel-data` branch (one commit, always the newest).
2. Check it: `sha256sum -c intel-latest.tar.gz.sha256`, then `vigilsutra intel verify intel-latest.tar.gz`. The maintainer key ships inside the package, so no `intel trust` is needed.
3. `vigilsutra intel import intel-latest.tar.gz`. Audits then use it and work offline.
4. Require fresh data: `vigilsutra audit . --max-intel-age 3d`. Block known-exploited and likely-exploited dependencies: `--fail-on-kev`, `--min-epss 0.1`. Block only those past CISA's remediation date: `--fail-on-overdue-kev`.

The reusable workflow and `action.yml` do steps 1 to 3 before every audit unless `intel` is set to false. The scan then matches the bundle to the lockfiles in that folder. It does not download one ecosystem at a time: the signed file is one bundle, and the match uses only the packages the project has. `--max-intel-age 36h` fails the job when the published bundle is older than that, so a missed hourly run can still pass and a stale snapshot cannot.

A dependency finding then says whether it is on the known-exploited list, CISA's remediation due date, whether CISA records ransomware use, and the exploit probability with its percentile. Findings are ordered known-exploited and malicious first, then by severity, then by probability.

## What the job downloads

| Source | File in the bundle | Licence and attribution |
|---|---|---|
| OSV, 8 ecosystems (npm, PyPI, Go, crates.io, Packagist, RubyGems, Maven, NuGet) | `advisories/<ecosystem>.json.gz` | Records are CC-BY-4.0 or compatible, see https://osv.dev. The bundle manifest lists the source. |
| CISA Known Exploited Vulnerabilities | `kev.json` | US government work. |
| FIRST EPSS | `epss.json.gz` | Free to use with attribution to FIRST (https://www.first.org/epss). |
| VigilSutra campaign list | `campaigns.json` | Apache-2.0, from `campaigns/campaigns.json` in this repository. |
| endoflife.date | `eol.json.gz` | MIT. Its API v1 is marked beta, so the schema version it sends is stored in the file. |

Terms for all data are also listed in [THIRD_PARTY_DATA.md](../THIRD_PARTY_DATA.md).

The data is only matched by package name and version range. It is a snapshot made at the time in the manifest, not a live feed.

## Publishing rules

- Scheduled four times an hour, and run by hand. GitHub does not guarantee scheduled runs and delays or drops them, so hours can pass between runs; check the build date in the release notes, or gate with `--max-intel-age`. Only on the real repository, never on a fork.
- Before downloading, the job asks each source for its change tag (`ETag`). When every tag is the same as for the published bundle, and that bundle is under 1 hour old, the run stops there.
- Publishes when the data or a source tag changed, or when the last bundle is older than 1 hour, so the date keeps moving. GitHub can still delay a scheduled run.
- Signs with the private key held in the `INTEL_SIGNING_KEY` secret of the `intel-signing` environment. Before publishing, the job runs `intel verify` on the file it made with the shipped key.
- The `intel-latest` release is excluded from the npm publish workflow, and the `intel-data` branch is one force-pushed commit, so history does not grow.

## One-time setup (maintainer)

1. Repository Settings, Environments, New environment `intel-signing`. Limit it to the `main` branch.
2. In that environment add a secret `INTEL_SIGNING_KEY` holding the whole PEM text of the private key. Never paste it anywhere else.
3. Run the workflow once by hand (Actions, intel, Run workflow) and check the release.

If the secret is missing the job says so and publishes nothing.

## Rotating or losing the key

Ship a new public key in `intel/trusted-keys.json` in a release, keep the old key until its `notAfter` date, then replace the secret. Bundles signed with a key the installed package does not know are refused.

## Adding an attack campaign

Edit `campaigns/campaigns.json` in a pull request. The next intel run publishes it; no new release of the scanner is needed.

```json
{
  "campaigns": [
    {
      "id": "example-2026-01",
      "name": "Short name",
      "date": "2026-01-31",
      "reference": "https://example.com/the-report-that-shows-the-evidence",
      "packages": [{ "ecosystem": "npm", "name": "package-name", "versions": ["1.2.3"] }]
    }
  ]
}
```

Rules: list only versions the reference names; every campaign needs an https reference; ecosystems are `npm`, `pypi`, `golang`, `cargo`, `composer`, `gem`, `maven` and `nuget`. A bad entry stops the intel job. The example above is not a real campaign.

A campaign may also list `files`, plain file names such as `router_init.js` that it drops into a package. `vigilsutra audit --installed` reports an installed package that holds one (`VS-SUPPLY-006`). Only the name is compared, so list names that are unusual.
