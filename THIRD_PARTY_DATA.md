# Third-party data

The code of VigilSutra is Apache-2.0. Some data it ships or builds comes from others and keeps its own terms.

| Data | Where it is | Source | Terms and attribution |
|---|---|---|---|
| Advisory snapshot (ids, version ranges, severity) | `advisories/db.json.gz`, in the package | [OSV](https://osv.dev), which collects the GitHub Advisory Database, the OpenSSF malicious-packages list and other sources | Each source's own licence; GitHub Advisory Database is CC-BY 4.0. See `NOTICE` |
| Advisories in the intel bundle | `advisories/<ecosystem>.json.gz` | OSV exports for npm, PyPI, Go, crates.io, Packagist, RubyGems, Maven, NuGet | As above |
| Known exploited vulnerabilities | `kev.json` in the bundle | CISA KEV catalog | US government work. VigilSutra is not endorsed by CISA |
| Exploit probability | `epss.json.gz` in the bundle | [EPSS by FIRST.org](https://www.first.org/epss) | Free to use with attribution to FIRST |
| End-of-life dates | `eol.json.gz` in the bundle | [endoflife.date](https://endoflife.date) | MIT licence |
| Campaign list | `campaigns/campaigns.json`, `campaigns.json` in the bundle | Written for VigilSutra, each entry with a public reference | Apache-2.0 |

Reports name the threat and lifecycle sources and their dates. Provider names and product names belong to their owners.
