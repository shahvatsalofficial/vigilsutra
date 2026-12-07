<!--meta nav="Glossary" group="Trust" desc="Each term in one plain sentence, plus an example."-->
# Glossary

<p class="lead">One sentence each, then an example. These words show up in the reports.</p>

## Baseline

A saved list of finding ids you accept for now, so later scans report only new ones.

Example: You run baseline on an old repo so the pull request fails only on new rows.

## Confidence

How sure the rule is that the match is real: high, medium, or low.

Example: A high confidence secret shape is more sure than a medium one.

## Confirmed

The evidence alone settles the row, for example a token in a known shape.

Example: A real-looking GitHub token shape can be confirmed.

## CWE

A public list of weakness types. Shown so you can read more. Not a control mapping.

Example: CWE-798 means a hard-coded password in that public list.

## Exit code

The number the command returns to the shell when it stops.

Example: A CI job treats exit code 1 as a failed build.

## False positive

A row that is not a real problem.

Example: A password in a tutorial file can be a false positive.

## Finding

One row: a rule, a file, a line, and how sure the tool is.

Example: One privileged container is one finding.

## Fingerprint

A stable id for a finding that ignores the line number and the secret value.

Example: Moving a line down does not create a new fingerprint.

## History

Older git objects the scan reads without running the git program.

Example: A deleted key can still show up in history.

## Potential

A pattern match that a person must confirm.

Example: eval in a sample server is often potential, not confirmed.

## Redaction

Replacing a secret value with [REDACTED] before any output.

Example: The report shows the variable name and [REDACTED], not the password.

## Rule

One check with an id, a fix, and a note about when it is a false positive.

Example: VS-K8S-001 is the rule for a privileged container.

## SARIF

A file format GitHub code scanning can upload.

Example: The CI job writes vigilsutra.sarif and uploads it.

## Severity

How bad the finding would be if it is real: critical, high, medium, low, or info.

Example: A leaked key is usually high or critical.

## Waiver

A dated exception for one rule on one path.

Example: A waiver can name you and an end date.

## Report folder

The vigilsutra-report directory the scan writes for people to open.

Example: report.html in that folder is the page you read first.
