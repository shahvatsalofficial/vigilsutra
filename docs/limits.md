# What VigilSutra does not detect

Generated from the scanner by `node docs/gen-limits.mjs > docs/limits.md`. A report with no findings is not proof that a project is secure.

## Not assessed

- authentication and authorization design
- runtime and cloud state
- mobile applications
- object-field, dynamic-import, and call-return taint

## Assessed, within the limits below

- secrets
- cicd
- containers
- iac
- code
- ai-agents
- privacy
- process
- supply
- git history and the bundled advisory snapshot, unless you turn them off

## How far the checks go

- 112 rules (version 1.18.0), of which 32 are beta: they were tried mostly on test cases.
- Rules match text patterns. Code is not executed, and data flow is followed only for some JavaScript and Python request values.
- A secret finding shows that a value has the format of a credential. No credential is tested.
- Advisory matching compares versions with a bundled snapshot. Newer advisories are missing, and reachability is not checked.
- Binary files, files over the size limit and ignored paths are not read.
- Recall on real projects has not been measured by someone other than the maintainer.
