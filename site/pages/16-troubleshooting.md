<!--meta nav="Troubleshooting" group="Learn" desc="What the message means, and the plain fix. Includes the exit codes."-->
# Troubleshooting

<p class="lead">Match the message, then do the plain fix. Exit codes are the same numbers the command returns.</p>

| You see | What to do |
|---|---|
| Command not found | Use npx vigilsutra, or install Node.js 20 or newer and open a new terminal. |
| Hook cannot find the command | The hook has a short PATH. Call the program by its full path, or install it where the hook can see it. |
| Scanned 0 files | Files were ignored, too large, or not text. Try --no-policy if a policy ignores everything. |
| The scan stopped early | It hit a time or size limit. Narrow the folder, or raise the limit. With --fail-on, an early stop exits 3. |
| Exit code 1 | A finding reached the fail level, or verify saw something new. |
| Exit code 2 | A flag, a policy file, or another input was not valid. |
| Exit code 3 | The scan did not finish and --fail-on was set, so the job must not pass. |
| Exit code 4 | The tool hit an internal error. Report it with SECURITY.md if it is sensitive, otherwise open an issue. Use fake values. |
| A row you disagree with | Run vigilsutra explain and the rule id. Then baseline it or waive it if it is truly safe. |
| Windows file links | Links are not followed. That is on purpose. |

The full command list is on the [CLI page](cli.md).
