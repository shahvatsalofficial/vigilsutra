# Privacy statement

VigilSutra AI collects nothing. It has no telemetry, account, cloud service or update check, and no command contacts any host.

## What it reads

- The files of the folder you name, and the git objects of that repository.
- The policy, baseline, rule and advisory files you point it to.
- The installed intel bundle and trusted-key list in the intel folder (`VIGILSUTRA_INTEL_DIR`, or your user data folder), if you imported one.
- Files you name to `ingest`, `image`, `brief --inventory-from`, `audit --vex` and `evidence --sign-key`. `lsp` reads the text your editor sends; `mcp` reads the last report of the folder you name.
- Untracked `.env` files only with `--local`. Commit author names only with `--authors`. Email addresses are never read.

## What it writes

- A `vigilsutra-report/` folder (or `--report-dir`), readable by its owner only. `--no-report` writes none.
- Files you ask for with `--out` or `--sbom`.
- `brief` writes its history to `.vigilsutra/` in the project (or `--state`); `evidence` writes a bundle folder. Neither holds secret values; the bundle holds redacted excerpts.
- `image` copies the dependency files found in the image into a temporary folder to read them, and removes the folder afterwards.
- `intel import` and `intel trust` write into the intel folder (owner-only); `intel export` writes the file you name.
- `init`, `fix --apply`, `baseline`, `triage` and `adapters install` write into your project, and only when you run them. `triage` stores the name you pass with `--owner` in each waiver.

Reports hold file paths and redacted excerpts. Secret values are not written. Treat reports of private code as private.

## The hourly intel job

The maintainers' GitHub Actions job downloads public data (OSV, CISA KEV, FIRST EPSS, endoflife.date) and publishes a bundle. That job is not part of the package. The scanner never contacts the bundle host; you download the file yourself. See docs/intel-pipeline.md.

## What it sends

Nothing. Check it yourself:

```bash
vigilsutra doctor --prove-offline .
```

This runs an audit with Node's network, DNS and process functions replaced by ones that record and refuse each call. It checks that run on that machine. It does not cover native code or worker threads, so for a check outside Node use the operating system:

```bash
unshare -n vigilsutra audit .                  # Linux: no network interfaces at all
strace -f -e trace=network vigilsutra audit .  # Linux: list network system calls
node --permission --allow-fs-read=* "$(npm root -g)/vigilsutra/dist/cli.js" audit . --no-report
```

The last command uses Node's permission model (Node 22.13 or later), which refuses subprocesses and workers but not network access.

## Other tools

AI use is optional and outside this tool. If an AI assistant reads a report, that assistant's data policy applies. `VS-PRIV-*` findings are engineering prompts, not legal conclusions.
