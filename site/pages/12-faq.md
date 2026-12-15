<!--meta nav="FAQ" group="Trust" desc="Short answers. Each answer is under 80 words. The same text is in the README."-->
# FAQ

<p class="lead">Short answers. The same words are in the README. The questions work with JavaScript turned off.</p>

<details class="q">
<summary>What is VigilSutra?</summary>
<p>VigilSutra is a command you run on a folder of code. It reads the files on your computer. It lists secrets and risky settings it knows how to spot. It also says how to check the fix. It does not send the files anywhere.</p>
</details>

<details class="q">
<summary>Does it send my code anywhere?</summary>
<p>No. The scan makes no network request. It does not phone home, and it does not count how you use it. A test checks this. If you paste a report into an AI chat, that chat's own rules apply. Share the redacted results file, not the source.</p>
</details>

<details class="q">
<summary>What will it not find?</summary>
<p>It will not find every bug. It does not test a live site. It does not prove a password works. It does not judge the design of login. It can miss a secret type it has no rule for. A clean report is not proof the project is safe.</p>
</details>

<details class="q">
<summary>How do I read a result?</summary>
<p>Open vigilsutra-report/report.html. Start with the first plain sentence. Then look at the high rows. Each row names a rule, a file, and a line. The value of a secret is replaced with [REDACTED]. Run vigilsutra explain and the rule id to read the fix.</p>
</details>

<details class="q">
<summary>What is a false positive?</summary>
<p>A false positive is a row that looks like a problem but is not one. A test password in a sample file is a common case. Read the line. If it is not a real secret, record a waiver with your name and a date. Do not delete a real key and call it fixed.</p>
</details>

<details class="q">
<summary>How do I fix the top three?</summary>
<p>Fix the first high row, then the next, then the next. For a setting, edit the file or preview with vigilsutra fix . For a leaked key, rotate it at the provider first. Then run vigilsutra verify against the earlier results file.</p>
</details>

<details class="q">
<summary>How do I use it in CI?</summary>
<p>Add a job that runs npx vigilsutra audit . --fail-on high. Pin the version. Give the job read access to the code. On a pull request you can also ask for one comment. The CI page shows a full example. A fork cannot post that comment.</p>
</details>

<details class="q">
<summary>Does CI see new vulnerabilities?</summary>
<p>Yes, when you use the GitHub Action. Before the scan it downloads the signed hourly file from this project, checks it, and imports it. The scan then matches that file to the lockfiles in your folder. The scan itself does not go online. A local command uses the copy shipped in the package until you import a newer file.</p>
</details>

<details class="q">
<summary>How do I report a bug?</summary>
<p>Open a GitHub issue and pick the form. Use a tiny example and fake values only. Never paste a real key. If the bug is in VigilSutra itself and an attacker could use it, follow SECURITY.md instead of a public issue.</p>
</details>

<details class="q">
<summary>Do I need an account or an API key?</summary>
<p>No. You need Node.js 20 or newer. There is no sign-in. The scan does not call an AI model. An AI assistant can run the command for you, but that part is optional.</p>
</details>

<details class="q">
<summary>Does it attack live systems?</summary>
<p>No. It only reads files you point it at. It does not log in to servers. It does not try passwords. It does not change a file unless you pass --apply to the fix command.</p>
</details>

<details class="q">
<summary>Which files does it understand?</summary>
<p>Secret checks read any text file. Code checks cover JavaScript and TypeScript. They also cover Python. Config checks cover Docker, Kubernetes, Terraform, and GitHub Actions. They also cover AI helper files. Other languages get the secret checks only.</p>
</details>

<details class="q">
<summary>Why does a row say potential?</summary>
<p>Potential means the pattern matched, and a person still needs to confirm it. The tool cannot always prove the value is used. Confirmed means the shape of the secret is enough on its own. Read the line before you treat a potential row as real.</p>
</details>

<details class="q">
<summary>Will it find a secret I already deleted?</summary>
<p>It can. It reads old git objects without running git, until it hits the time limit. A file bigger than 1 MiB is skipped. Deleting the line does not undo a leak. If a key was ever committed, rotate it.</p>
</details>

<details class="q">
<summary>What do I do when it finds a key?</summary>
<p>Rotate or revoke the key at the provider first. Then remove it from the file and from history if you can. Put the new value in an environment variable or a secret store. Editing the line alone does not close the leak.</p>
</details>

<details class="q">
<summary>How do I hide a finding I accept?</summary>
<p>Use the smallest exception you can. A baseline hides what exists today. A waiver hides one rule on one path until a date. A past date does not hide it. Turning a rule off hides it for the whole project.</p>
</details>

<details class="q">
<summary>Can I reuse a Gitleaks setup?</summary>
<p>Yes. Run vigilsutra import on the Gitleaks file, a detect-secrets baseline, or a TruffleHog config. It writes new files. It never overwrites, and it never runs a command from those files. It lists what it could not carry over.</p>
</details>

<details class="q">
<summary>What does the secret benchmark measure?</summary>
<p>VigilSutra found every made-up secret in the small set. Gitleaks, TruffleHog, Kingfisher, and detect-secrets also ran. See the table. This is not a score on real code.</p>
</details>

<details class="q">
<summary>Can it comment on a pull request?</summary>
<p>Yes. The GitHub Action keeps one comment and edits it on the next push. The comment names rules and files. It does not include the secret. The job needs pull-requests write. Without that right, the text goes to the job summary.</p>
</details>

<details class="q">
<summary>What do the exit codes mean?</summary>
<p>0 means nothing reached the fail level. 1 means a finding did, or verify saw a new one. 2 means a bad flag or a bad policy file. 3 means the scan stopped early and fail-on was set. 4 means a bug inside the tool. Please report code 4.</p>
</details>

<details class="q">
<summary>Why did it scan zero files?</summary>
<p>Every file was ignored, too large, or not text. Read the skip counts on the summary line. A project policy of star-star ignores everything. Try --no-policy to see if that policy is the cause.</p>
</details>

<details class="q">
<summary>The command was not found. What now?</summary>
<p>The shell cannot see the program. Use npx vigilsutra so npm runs it. Or install Node.js 20 or newer and open a new terminal. On a git hook, the hook may have a shorter PATH than your terminal.</p>
</details>

<details class="q">
<summary>Does it follow links on Windows?</summary>
<p>No. It does not follow file links. That is on purpose, so a link cannot make the scan read a file outside the folder you named.</p>
</details>

<details class="q">
<summary>Is this a compliance certificate?</summary>
<p>No. It does not claim a standard, a law, or an audit badge. CWE numbers are labels to help you read. They are not a control mapping. The tool is not legal advice.</p>
</details>

<details class="q">
<summary>What does the Scorecard badge mean?</summary>
<p>The badge at the top of the README grades this repository. It does not grade your code. On 14 December 2026 the grade was 7.2. A weekly job fails if the grade or a named check goes down. A higher grade is fine. Eight is not required. Your own scan does not call that job.</p>
</details>

<details class="q">
<summary>Who maintains it?</summary>
<p>Vatsal Shah maintains it. The license is Apache-2.0. There is no warranty. Report a product bug with a GitHub issue. Report a vulnerability in this tool through SECURITY.md.</p>
</details>

<details class="q">
<summary>What will it not change on disk?</summary>
<p>A normal scan only writes the report folder, and that folder is gitignored. vigilsutra fix prints a preview and writes nothing until you pass --apply. It never deletes a secret. It never rewrites a key into a safe value.</p>
</details>
