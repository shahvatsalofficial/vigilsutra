# Stack inventory and end of life

Both commands read your files only. Neither goes online.

## `vigilsutra stack [path]`

Lists what the project runs on or builds with:

| Kind | Read from |
|---|---|
| runtime | `.nvmrc`, `.node-version`, `engines.node`, `.python-version`, `runtime.txt`, `.ruby-version`, `Gemfile`, `.tool-versions`, `go.mod`, `global.json`, `composer.json`, `pom.xml` |
| image | `Dockerfile` `FROM` lines; `image:` in compose, Kubernetes and workflow files |
| service | Terraform `engine` and `engine_version`, EKS and GKE versions, `Chart.yaml` dependencies |
| action | `uses:` in `.github/workflows` |
| terraform | provider and module versions, `required_version` |
| framework | Angular, Vue, React, Django, Rails, Laravel and Spring Boot found in lockfiles |

Packages come from the same dependency files the audit reads. What names something without a version (an image with no tag, a value built from a variable) is listed under "Not identified".

`--format json` gives the whole inventory, and `--format cyclonedx` a CycloneDX 1.6 bill of materials with a purl for each entry. CPE names are given only for products in a short built-in table.

## `vigilsutra eol [path]`

Needs an intel bundle with `eol.json` (`vigilsutra intel import`, see [using VigilSutra with no network](air-gap.md)). Data comes from [endoflife.date](https://endoflife.date) (MIT).

- `END OF LIFE`: security support is over.
- `ENDING`: it ends within `--warn-days` days (default 90).
- `unknown`: no product or release cycle matches, or the version is a range. Nothing is guessed.

`--fail-on-eol` exits 1 when something is past end of life, and 3 when there is no lifecycle data. `--ics eol.ics` writes the end dates to a calendar file.

## In `audit` reports

With the same bundle installed, `audit` reports `VS-EOL-001` (past end of life, medium) and `VS-EOL-002` (ends soon, low). They are left out with `--no-intel`, `--no-advisories`, `--advisories`, `--staged` and `--since`.

| Policy key | Meaning |
|---|---|
| `eol.warnDays: 180` | Warn this many days before support ends (default 90). Used by `audit` and `eol` |
| `eol.fail: true` | `audit` and `eol` exit 1 when something is past end of life; the same as `--fail-on-eol` |

## Limits

- Files are read line by line, not with full YAML or HCL parsers; unusual layouts can be missed.
- A Java version is judged only when the file names the distribution: an `eclipse-temurin`, `amazoncorretto`, `sapmachine` or `azul/zulu-openjdk` image, or `java temurin-…`, `corretto-…`, `zulu-…`, `liberica-…`, `sapmachine-…` or `oracle-…` in `.tool-versions`. A version in `pom.xml` is listed but not judged.
