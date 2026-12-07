<!--meta nav="First 15 minutes" group="Learn" desc="Scan the sample project, read one row, preview a fix, and compare."-->
# First 15 minutes

<p class="lead">You will scan the sample that ships in this repository, read one row, preview a fix, and compare. Nothing leaves your machine. The numbers below are the shortened sample already printed on the five-minute page. They are not a new measurement.</p>

## Minutes 0 to 3: get the sample

You need Node.js 20 or newer.

```bash
git clone https://github.com/shahvatsalofficial/vigilsutra.git
cd vigilsutra
npx vigilsutra report examples/intentionally-insecure
```

## Minutes 3 to 7: read the summary

```term vigilsutra report examples/intentionally-insecure
HIGH     VS-K8S-001  Kubernetes container runs privileged
         deployment.yaml:13  [confirmed, confidence high]
         evidence: privileged: true
HIGH     VS-CODE-001  Dynamic code execution (eval / new Function / exec)
         server.js:7  [potential, confidence medium]
         evidence: eval(req.body.expr);
MEDIUM   VS-SECRET-004  Hardcoded credential assigned to a secret-named variable
         server.js:3  [potential, confidence medium]
         evidence: const db_password = "[REDACTED]";

Summary: 0 critical, 8 high, 5 medium, 2 low, 1 info
```

The password is shown as [REDACTED]. Open vigilsutra-report/report.html and start with the first sentence.

## Minutes 7 to 11: explain one row

```bash
npx vigilsutra explain VS-K8S-001
```

The text says when the row is real and when it is a false positive.

## Minutes 11 to 15: preview a fix and compare

```bash
npx vigilsutra fix examples/intentionally-insecure
npx vigilsutra audit examples/intentionally-insecure --format json --out before.json --no-report
```

fix writes nothing until you pass --apply. It will not delete a secret. After you edit a file, run:

```bash
npx vigilsutra verify examples/intentionally-insecure --previous before.json
```

"No longer detected" means the rule stopped matching. Read the edit. For a real key, rotate it at the provider.
