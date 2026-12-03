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

## Limits

- Files are read line by line, not with full YAML or HCL parsers; unusual layouts can be missed.
- End-of-life results are reported by this command only. They are not yet findings in `audit` reports, and the policy file has no keys for them.
- Java distributions are listed but not judged, because the files do not say which distribution is used.
