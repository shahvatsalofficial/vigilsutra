# After the scan: exposed secrets, exports, daily briefs, questions, VEX and evidence

An audit reads the files you point at and does not contact anything. `intel sync` also stays on disk: it reads zip files you already downloaded. Two commands use the network, and only when you ask: `watch-org` with a token, and `watch --notify-url` or `brief --notify-url`. The notify request sends finding counts, not file contents or secret values. Nothing in an input file is run.

## An exposed credential

```bash
vigilsutra exposure VS-SECRET-008
vigilsutra exposure 3f9a1c2b            # a fingerprint from vigilsutra-report/results.json
vigilsutra exposure 3f9a1c2b --disclose # a private note to send the owner
```

You get five steps in order: invalidate, investigate, remove, replace, prevent, with the provider's page for revoking where VigilSutra knows it. The remote address of the repository is shown without any user name or token. The note from `--disclose` names the place and never the value.

VigilSutra does not test whether a credential works. `watch-org` lists public repository names when you set a token. It is separate from `exposure`.

A local pwned check hashes a value from stdin with SHA-256 and looks for that hash in a file you supply (`HASH:count` lines). It does not use SHA-1 and it does not contact a breach service. The value is not printed:

```bash
vigilsutra pwned ranges.txt < secret.txt
```

## Exports you already have

| `--type` | Make the file with | What happens |
|---|---|---|
| `tfplan` | `terraform show -json plan.out > plan.json` | Each planned resource is written out with its resolved values and judged by the Terraform rules, so a value that came from a variable is seen. Values Terraform marks sensitive are not read. |
| `k8s` | `kubectl get deploy,sts,ds,po,svc,ing,role,clusterrole,rolebinding,clusterrolebinding -A -o json > cluster.json` | Each object is judged by the Kubernetes rules. `data` and `stringData` of a Secret are not read, and annotations are dropped. |
| `sarif` | any tool that writes SARIF | Each failing result is listed as `VS-EXT-001` with the other tool's severity. |
| `prowler` | `prowler aws -M json-ocsf` | Each `FAIL` is listed as `VS-EXT-001`. |
| `helm` | a JSON list of objects with `apiVersion` and `kind` | Same rules as `k8s`. |
| `scoutsuite` | ScoutSuite JSON with `services` | Flagged items are listed as `VS-EXT-001`. |
| `steampipe` | JSON rows with `control_id` and `status` | Rows whose status is `alarm` are listed as `VS-EXT-001`. |

```bash
vigilsutra ingest plan.json --type tfplan --fail-on high
```

Paths such as `plan/aws_security_group.web.tf` and their line numbers refer to the rendering, not to your source files. The same problem found by `audit` in source and by `ingest` in a plan is reported by both unless you pass `--with-audit`, which keeps the audit findings and drops an ingest row with the same rule, path, line and excerpt. Duplicate rows inside one imported file are dropped. Results of other tools are not checked by VigilSutra. Inputs are limited to 64 MB and 20,000 entries; past that the result is marked incomplete.

## What changed since last time

```bash
vigilsutra brief .                      # first run records, later runs report
vigilsutra brief . --fail-on high       # exit 1 only for something new or worse
```

The history is `.vigilsutra/brief.json`: rule ids, places, package versions and dates, never an excerpt. "Worse" means a new advisory for the same package version, a package now on the known-exploited list or now reported as malicious, or a higher severity. Something is counted as gone only when the run could have seen it: not after an incomplete scan, and not for git history or advisories that were skipped. The mean number of days from first seen to gone is shown once there is something to average.

If you use `--fail-on` as a gate, keep the history where a change under review cannot edit it: anyone who can write the file can make a finding look old. `brief` says so when git tracks it.

To watch what you actually deployed, save an SBOM with each build and check that file as new advisories arrive:

```bash
vigilsutra brief . --inventory-from deployed.cdx.json --state deployed-brief.json
```

Import a current intel bundle first, or the answer can only be as new as the snapshot in the package. A brief does not send messages unless you pass `--notify-url`. That request contains finding counts only. A CronJob and a systemd timer are the durable way to repeat a run. `watch --every` repeats in one process for `--max-runs` times and is a poor scheduler.

### Run it daily

GitHub Actions, keeping the history between runs with the cache:

```yaml
on:
  schedule:
    - cron: "17 6 * * *"
permissions:
  contents: read
jobs:
  brief:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4   # pin to a commit in your repository
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - uses: actions/cache@v4
        with: { path: .vigilsutra, key: "brief-${{ github.run_id }}", restore-keys: brief- }
      - run: npm install --global vigilsutra
      - run: vigilsutra brief . --fail-on high >> "$GITHUB_STEP_SUMMARY"
```

Kubernetes CronJob. The history file lives on the volume. The image is one you build; this manifest does not pull a scanner image.

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: vigilsutra-brief
spec:
  schedule: "17 6 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: brief
              image: vigilsutra-brief:local
              args: ["brief", "/work", "--state", "/state/brief.json", "--fail-on", "high"]
              volumeMounts:
                - { name: work, mountPath: /work, readOnly: true }
                - { name: state, mountPath: /state }
          volumes:
            - { name: work, persistentVolumeClaim: { claimName: project } }
            - { name: state, persistentVolumeClaim: { claimName: brief-state } }
```

systemd timer `vigilsutra-brief.timer` plus the service below:

```ini
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

systemd, in `vigilsutra-brief.service`:

```ini
[Service]
Type=oneshot
ExecStart=/usr/local/bin/vigilsutra brief /srv/project --state /var/lib/vigilsutra/brief.json
```

## Ask a question

```bash
vigilsutra ask "is axios 1.14.1 safe"
vigilsutra ask "is requests 2.19.0 safe" --ecosystem pypi
vigilsutra ask CVE-2021-44228
vigilsutra ask "eol nodejs 18"
```

Answers come from the installed intel bundle, else from the snapshot in the package, and say which and from what date. No language model is involved. "No recorded advisory" is never an assurance. CVE ids and end-of-life questions need an intel bundle: the packaged snapshot lists GHSA and MAL ids without CVE aliases.

## For an AI assistant (MCP)

```json
{ "mcpServers": { "vigilsutra": { "command": "vigilsutra", "args": ["mcp", "."] } } }
```

`mcp` speaks the Model Context Protocol over standard input and output. Tools: `check_package`, `check_component`, `lookup_cve`, `eol`, `project_status`, `explain_finding`, `campaigns`. `check_component` takes one `cpe:2.3` string and answers from end-of-life data. It does not treat a CPE as a package name. All are read-only. `project_status` and `explain_finding` read the last report in the folder you named. Text from advisories and projects has control characters removed, is cut to length and is marked as data, which lowers but does not remove the risk of an assistant following instructions hidden in it.

## VEX: "this does not affect us"

```bash
vigilsutra vex vigilsutra-report/results.json --author ada --out project.openvex.json
# edit: set "status": "not_affected" and add "justification" or "impact_statement"
vigilsutra audit . --vex project.openvex.json
```

OpenVEX and CycloneDX VEX are read. A package finding is left out only when every advisory on it, by id or CVE alias, has a `not_affected` (or `false_positive`) statement with a reason for that exact version. A malicious package is never left out. VEX is read only from the file you name on the command line, never from the scanned project by itself, and the report says how many findings it removed.

## Evidence for an audit

```bash
vigilsutra brief .                      # run regularly: it records when each finding first appeared
vigilsutra evidence . --framework soc2  # or iso27001, pci
vigilsutra evidence verify vigilsutra-evidence/soc2-2026-12-05 --public-key evidence.pub.pem
```

The bundle holds `evidence.md`, `evidence.json`, `results.json` and `SHA256SUMS`: scope, tool, rules and data versions, findings per control, what cannot be assessed, waivers with owner and expiry, and ages of open findings. With `--sign-key` (an unencrypted Ed25519 private key that you keep outside the project) the checksums are signed. `verify` without a public key only shows that the files match the checksums, which anyone who edits them can rewrite.

Time limits come from the policy:

```yaml
sla.critical: 7
sla.high: 30
```

`--fail-on-overdue` exits 1 when a finding is older than its limit, and 3 when there is no limit, history or complete scan to judge by. Ages start at the first `brief` run that saw the finding.

The mapping of findings to controls is by rule category, in [`policies/controls.json`](../policies/controls.json). It is a short, community-editable table, not a reading of the standards by an assessor. **A bundle is supporting evidence, not certification or compliance.** CIS benchmarks are not mapped.

## A container image

```bash
docker save -o app.tar app:latest
vigilsutra image app.tar --sbom app.cdx.json --fail-on high
```

The file is read directly; no daemon is used and nothing in the image is run. You get secrets in every layer, including files deleted or replaced later (the finding names the layer), secrets in the image's environment variables, a finding when the image starts as root, advisory matches for npm and Python packages installed in the final filesystem and for lockfiles in it, and an SBOM that also lists Debian, Ubuntu and Alpine packages.

Limits: distribution packages are listed but **not matched against advisories**; RPM databases are not read; only the first image of an archive is read; zstd layers are not read and make the result incomplete; the file may be at most 1 GB and a compressed layer may unpack to at most 256 MB. In layers, files under `usr/share`, `usr/lib`, `node_modules`, `site-packages` and similar are not checked for secrets.

## In your editor

```bash
vigilsutra lsp .
```

A Language Server over standard input and output: findings for the open file as you type, severity mapped to the editor's, and the rule's explanation and fix on hover. It reads the text the editor sends and the project's policy, and nothing else; advisories and git history are left to `audit`. Agent instruction files are checked like any other.

Neovim:

```lua
vim.lsp.start({ name = "vigilsutra", cmd = { "vigilsutra", "lsp" }, root_dir = vim.fn.getcwd() })
```

Any editor with a generic LSP client can start the same command. `editors/vscode` starts that server, shows diagnostics, and offers Explain. A VS Code window was not opened for this release.
