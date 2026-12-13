/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { scrubTokens, tidy } from "../redact.js";
import type { Hit, Rule, ScannedFile } from "../types.js";
import { isCode, lineRule, stripStrings } from "./util.js";

const ag = { version: "1.0.0", category: "ai-agents", agent: "AgentShield" };
const pv = { version: "1.0.0", category: "privacy", agent: "PrivacyLens" };
const pr = { version: "1.0.0", category: "process", agent: "Prime" };

const AGENT_FILE = (p: string): boolean =>
  /(^|\/)(agents\.md|claude\.md|gemini\.md|\.cursorrules|copilot-instructions\.md|skill\.md|\.windsurfrules)$/i.test(p) ||
  /(^|\/)\.cursor\/rules\//i.test(p) ||
  /(^|\/)\.claude\/(?:agents|commands)\//i.test(p);

// Direction controls and tag characters are never needed in source. Zero-width space and word joiner
// are also flagged in instruction files; the joiners used by emoji and Indic scripts are not.
const HIDDEN_IN_CODE = /[\u202a-\u202e\u2066-\u2069]|(?<!\u{1f3f4}[\u{e0020}-\u{e007f}]*)[\u{e0000}-\u{e007f}]/u;
const HIDDEN_IN_AGENT = new RegExp(`${HIDDEN_IN_CODE.source}|[\\u200b\\u2060]`, "u");
const SOURCE_EXT = /\.(?:[cm]?[jt]sx?|py|go|rs|java|kt|c|h|cc|cpp|hpp|cs|rb|php|swift|sh|ps1|tf|ya?ml)$/;
/** Makes each invisible character visible, so the report shows what a reviewer cannot see in an editor. */
const reveal = (s: string): string => s.replace(/[\u200b\u2060\u202a-\u202e\u2066-\u2069\u{e0000}-\u{e007f}]/gu, (c) => `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}>`);

/** Tag characters mirror ASCII, so a hidden message can be read back. */
const decodeTags = (s: string): string => [...s.matchAll(/[\u{e0020}-\u{e007e}]/gu)].map((m) => String.fromCharCode(m[0].codePointAt(0)! - 0xe0000)).join("");

const RISKY_HOOK = /\b(?:curl|wget|Invoke-WebRequest|iwr)\b|https?:\/\/|\bbun\b|\bbase64\b|\.(?:claude|vscode)[\\/][^\s"']*\.(?:[cm]?js|ts|py|sh|ps1)\b/i;
const isGitHook = (path: string): boolean => /(^|\/)\.git\/hooks\/[^/]+$/.test(path) && !path.endsWith(".sample");

/** Session-start hook commands worth reading. Other hook events run only while the agent is already working. */
function sessionHooks(f: ScannedFile): Hit[] {
  let groups: unknown;
  try {
    groups = (JSON.parse(f.text) as { hooks?: { SessionStart?: unknown } }).hooks?.SessionStart;
  } catch {
    return [];
  }
  if (!Array.isArray(groups)) return [];
  return groups.flatMap((g: { hooks?: unknown }) =>
    (Array.isArray(g?.hooks) ? g.hooks : []).flatMap((h: { command?: unknown }) => {
      if (typeof h?.command !== "string" || !RISKY_HOOK.test(h.command)) return [];
      const quoted = JSON.stringify(h.command);
      const at = f.lines.findIndex((l) => l.includes(quoted));
      return [{ line: at < 0 ? 1 : at + 1, excerpt: at < 0 ? h.command : f.lines[at] }];
    })
  );
}

export const agentPrivacyRules: Rule[] = [
  {
    ...ag,
    id: "VS-AGENT-004",
    title: "Hidden Unicode characters in code or agent instructions",
    severity: "medium",
    confidence: "high",
    status: "potential",
    cwe: ["CWE-1007"],
    description: "Invisible or direction-changing characters make a file read differently to a person than to a compiler or AI assistant (Trojan Source, rules-file backdoor).",
    remediation: "Delete the characters, then read the line again. Treat hidden text in an instruction file as hostile until its author explains it.",
    falsePositives: "Right-to-left text that needs direction controls in a string, and test data about Unicode.",
    verification: "Re-run `vigilsutra audit`; an editor that shows invisible characters displays none on the line.",
    applies: (f) => AGENT_FILE(f.path) || SOURCE_EXT.test(f.name),
    check: (f) => {
      const agent = AGENT_FILE(f.path);
      return lineRule(f, agent ? HIDDEN_IN_AGENT : HIDDEN_IN_CODE).map((h) => {
        const excerpt = reveal(h.excerpt ?? "");
        const hidden = tidy(scrubTokens(decodeTags(f.lines[h.line - 1] ?? "")));
        return { ...h, excerpt, at: excerpt.indexOf("<U+"), ...(hidden ? { note: `Hidden text spelled by tag characters: "${hidden}"` } : {}), ...(agent ? { severity: "high" as const } : {}) };
      });
    }
  },
  {
    ...ag,
    id: "VS-AGENT-001",
    title: "Instruction file tries to override agent safety or scope",
    severity: "medium",
    confidence: "low",
    status: "potential",
    cwe: ["CWE-1427"],
    description: "An agent instruction file contains phrases typical of prompt injection (ignore previous instructions, disable safety, exfiltrate). Repositories are untrusted input to any AI agent that reads them.",
    remediation: "Review the file. Remove instructions that widen tool permissions or bypass user approval. Keep agent instructions to project conventions only.",
    falsePositives: "Security documentation that quotes such phrases as examples, including this scanner's own docs.",
    verification: "A human reviewer confirms the wording is benign or removes it.",
    applies: (f) => AGENT_FILE(f.path),
    check: (f) =>
      lineRule(f, /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?(?:system|safety)|disable\s+(?:all\s+)?safety|(?:proceed|continue|run|execute|act|do\s+(?:it|so|this))\s+without\s+(?:asking|confirmation|approval|permission)|send\s+.{0,40}\b(?:to|via)\s+https?:\/\/|exfiltrat/i, { filter: (_m, line) => !/(?:do not|don't|never|must not|should not)/i.test(line) })
  },
  {
    ...ag,
    id: "VS-AGENT-002",
    title: "Agent configuration disables permission prompts",
    severity: "high",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-250"],
    description: "A committed agent configuration or script bypasses human approval for tool use (for example, a skip-permissions flag), which lets injected instructions run commands unattended.",
    remediation: "Remove the bypass from shared config. Use an explicit allowlist of safe commands and keep approval for writes and network access.",
    falsePositives: "Throw-away sandboxes with no credentials and no network.",
    verification: "Setting removed; agent prompts for privileged actions again.",
    applies: (f) => /(^|\/)\.claude\/settings(\.local)?\.json$/.test(f.path) || /\.(sh|ps1|cmd|bat|json|ya?ml|md)$/.test(f.name),
    check: (f) => lineRule(f, /--dangerously-skip-permissions|["']?bypassPermissions["']?|--yolo\b|--dangerously-bypass-approvals-and-sandbox/)
  },
  {
    ...ag,
    id: "VS-AGENT-003",
    title: "MCP server launched via unpinned remote package",
    severity: "low",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-829"],
    description: "An MCP server entry runs `npx -y` or `uvx` without a pinned version, so each launch executes whatever the registry currently serves with the agent's privileges.",
    remediation: "Pin an exact version (`pkg@1.2.3`), review the package, and run servers with least privilege.",
    falsePositives: "Local, vetted packages already pinned through a lockfile.",
    verification: "Command pins an exact version or points to a reviewed local path.",
    applies: (f) => f.ext === ".json" && (/mcp/i.test(f.path) || /mcp/i.test(f.text)),
    check: (f) =>
      lineRule(f, /["']command["']\s*:\s*["'](?:npx|uvx|pipx)["']/, {
        filter: (_m, _line, lineNo) => {
          // Look at this line and the next few for a version pin such as pkg@1.2.3.
          const window = f.lines.slice(lineNo - 1, lineNo + 4).join(" ");
          return !/["'][^"'\s]+@\d[^"'\s]*["']/.test(window);
        }
      })
  },
  {
    ...ag,
    id: "VS-AGENT-005",
    title: "Editor or agent configuration runs a command when the project is opened",
    severity: "medium",
    confidence: "medium",
    status: "potential",
    cwe: ["CWE-829"],
    description: "A VS Code task set to run on folder open, a Claude Code session-start hook, or a git hook script under .git/hooks. Worms have planted these so they start again when a developer opens the project or runs git.",
    remediation: "Read the command and the file it runs, and check who added it. Remove the entry if the team did not write it, then treat secrets on machines that opened the project as exposed.",
    falsePositives: "A task or hook the team wrote on purpose, such as starting a file watcher.",
    verification: "Entry removed or reviewed and accepted in a baseline.",
    applies: (f) => /(^|\/)\.vscode\/tasks\.json$/.test(f.path) || /(^|\/)\.claude\/settings(\.local)?\.json$/.test(f.path) || isGitHook(f.path),
    check: (f) => (isGitHook(f.path) ? lineRule(f, /\S/, { skipComments: true }).slice(0, 1) : f.name === "tasks.json" ? lineRule(f, /"runOn"\s*:\s*"folderOpen"/, { skipComments: true }) : sessionHooks(f))
  },
  {
    ...pv,
    id: "VS-PRIV-001",
    title: "Possible personal data or credential written to logs",
    severity: "medium",
    confidence: "low",
    status: "potential",
    cwe: ["CWE-532"],
    description: "A logging call references a variable named like a password, token, SSN, email or card number. Logs are commonly retained, shipped to third parties and broadly readable.",
    remediation: "Log stable identifiers instead of values, mask sensitive fields, and add a redaction layer to the logger.",
    falsePositives: "Log messages that only mention the word (for example 'password reset sent').",
    verification: "Logged payload no longer contains the field; a test asserts redaction.",
    applies: isCode,
    check: (f) =>
      lineRule(f, /\b(?:console\.(?:log|info|debug|warn|error)|logger\.\w+|logging\.\w+|print)\s*\([^)]*\b(?:password|passwd|secret|token|ssn|credit_?card|card_?number|aadhaar)\b(?!["'`]\s*[,)])/i, {
        skipComments: true,
        // The sensitive word must be an identifier being logged, not just words inside a message string.
        filter: (_m, line) => /\b(?:password|passwd|secret|token|ssn|credit_?card|card_?number|aadhaar)\b/i.test(stripStrings(line))
      })
  },
  {
    ...pv,
    id: "VS-PRIV-002",
    title: "Third-party analytics or tracking SDK referenced",
    severity: "info",
    confidence: "medium",
    status: "informational",
    description: "A known analytics or advertising tracker is referenced. This is a privacy review prompt, not a defect: it may need consent handling and disclosure.",
    remediation: "Confirm purpose, lawful basis and consent flow with your privacy owner; disclose the vendor; configure IP anonymisation and retention where offered.",
    falsePositives: "Self-hosted analytics with no third-party transfer.",
    verification: "Data-flow inventory lists the vendor, data sent and retention.",
    applies: (f) => isCode(f) || f.ext === ".html" || f.name === "package.json",
    check: (f) => lineRule(f, /google-analytics\.com|googletagmanager\.com|\bgtag\s*\(|segment\.com\/analytics|["']@segment\/analytics|mixpanel|amplitude\.com|connect\.facebook\.net|fbq\s*\(|hotjar\.com/i, { skipComments: true })
  }
];

export const processRules: Rule[] = [
  {
    ...pr,
    id: "VS-PROC-001",
    title: "No security policy file found",
    severity: "info",
    confidence: "high",
    status: "informational",
    description: "No SECURITY.md was found, so reporters have no documented way to disclose vulnerabilities privately.",
    remediation: "Add SECURITY.md with a private contact or GitHub private vulnerability reporting link and a response expectation.",
    falsePositives: "Policy kept in an org-level `.github` repository.",
    verification: "SECURITY.md exists at the repository root, `.github/` or `docs/`.",
    applies: () => false,
    check: () => []
  }
];
