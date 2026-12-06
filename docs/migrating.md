# Moving from Gitleaks, detect-secrets or TruffleHog

`vigilsutra import <file>` reads the configuration of another secret scanner and writes what VigilSutra can use. It reads one file, runs nothing in it, sends nothing anywhere and never overwrites a file you already have.

| You have | Command | You get |
|---|---|---|
| Gitleaks `.gitleaks.toml` | `vigilsutra import .gitleaks.toml --policy-out .vigilsutra.yml --rules-out vigilsutra-rules.json` | Allowlisted paths become `ignore:` globs; your own `[[rules]]` become custom rules (`VS-CUSTOM-NNN`) |
| detect-secrets `.secrets.baseline` | `vigilsutra import .secrets.baseline --policy-out .vigilsutra.yml` | Each file with accepted findings becomes an `ignore:` glob |
| TruffleHog config | `vigilsutra import trufflehog.yml --rules-out vigilsutra-rules.json` | Custom detectors that have a regular expression become custom rules |

The tool is guessed from the file; pass `--type gitleaks|detect-secrets|trufflehog` when the name gives no hint.

## Before and after

Before, a Gitleaks file:

```toml
[allowlist]
paths = ['''test/fixtures/.*''']

[[rules]]
id = "acme-token"
regex = '''acme_[a-z0-9]{32}'''
```

```bash
vigilsutra import .gitleaks.toml --policy-out .vigilsutra.yml --rules-out vigilsutra-rules.json
vigilsutra audit . --rules vigilsutra-rules.json
```

After, `.vigilsutra.yml` has `ignore: [test/fixtures/**]` and `vigilsutra-rules.json` has one rule that finds `acme_` tokens.

## What is not carried over

The command prints a plain list. Typical items: entropy settings, rules that need a keyword prefilter, allowlists on a single commit, expressions VigilSutra's custom rules refuse (for safety they may not nest quantifiers), and verifiers that call a service. A baseline that names a file is turned into an ignore for the whole file, which is wider than the original single-line acceptance; review it. Findings are never hidden silently: the "not mapped" list is the check that the move is complete.

Review the two new files, then run `vigilsutra audit .` once and compare with your old scanner's last report before you remove the old scanner.
