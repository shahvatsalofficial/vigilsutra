/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import { join } from "node:path";
import { readRegular } from "./read-regular.js";
import { findRule } from "./rules/index.js";
import { ROTATION } from "./rules/secrets.js";
import { cleanText } from "./safe-text.js";

/** Where the provider lets the owner revoke a value. Printed for the reader; nothing is opened or called. */
const REVOKE: Record<string, string> = {
  "VS-SECRET-001": "https://console.aws.amazon.com/iam/home#/security_credentials",
  "VS-SECRET-003": "https://github.com/settings/tokens",
  "VS-SECRET-005": "https://api.slack.com/apps",
  "VS-SECRET-008": "https://docs.npmjs.com/revoking-access-tokens",
  "VS-SECRET-009": "https://dashboard.stripe.com/apikeys",
  "VS-SECRET-010": "https://console.cloud.google.com/apis/credentials",
  "VS-SECRET-012": "https://docs.gitlab.com/user/profile/personal_access_tokens/",
  "VS-SECRET-015": "https://platform.openai.com/api-keys",
  "VS-SECRET-016": "https://console.anthropic.com/settings/keys",
  "VS-SECRET-017": "https://huggingface.co/settings/tokens",
  "VS-SECRET-018": "https://app.sendgrid.com/settings/api_keys",
  "VS-SECRET-020": "https://console.aws.amazon.com/iam/home#/security_credentials",
  "VS-SECRET-023": "https://cloud.digitalocean.com/account/api/tokens",
  "VS-SECRET-024": "https://pypi.org/manage/account/",
  "VS-SECRET-026": "https://dashboard.stripe.com/webhooks"
};

export interface Exposure {
  ruleId: string;
  kind: string;
  location?: string;
  remote?: string;
  /** True when the git remote is on a public forge. The value is treated as already copied. */
  assumeCompromised?: boolean;
  revokeUrl?: string;
  steps: { step: "Invalidate" | "Investigate" | "Remove" | "Replace" | "Prevent"; actions: string[] }[];
}

const PUBLIC_FORGE = /^(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)$/i;

/** A remote on a public forge. Self-hosted hosts are not guessed. */
export function publicForge(remote: string | undefined): boolean {
  if (!remote) return false;
  try {
    return PUBLIC_FORGE.test(new URL(remote).hostname);
  } catch {
    return false;
  }
}

/** The first remote in the project's git config, without any user name or token in the address. */
export function remoteOf(root: string): string | undefined {
  const config = readRegular(join(root, ".git", "config"), 1024 * 1024)?.toString("utf8");
  const url = config && /^\s*url\s*=\s*(\S+)/m.exec(config)?.[1];
  return url ? cleanText(url.replace(/^(\w+:\/\/)[^/@]*@/, "$1"), 200) : undefined;
}

/** What to do about one exposed credential. The value itself is never needed and never shown. */
export function exposureFor(ruleId: string, opts: { location?: string; remote?: string; inHistory?: boolean } = {}): Exposure {
  const rule = findRule(ruleId);
  if (!rule || rule.category !== "secrets") throw new Error(`${cleanText(ruleId, 40)} is not a secret rule; exposure covers VS-SECRET findings (vigilsutra rules list)`);
  const revokeUrl = REVOKE[rule.id];
  const history = opts.inHistory ? "The value is in git history." : "Check git history too: deleting a line does not remove earlier commits.";
  const assumeCompromised = publicForge(opts.remote);
  return {
    ruleId: rule.id,
    kind: rule.title.replace(/ (in source|committed)$/i, ""),
    ...(opts.location ? { location: opts.location } : {}),
    ...(opts.remote ? { remote: opts.remote } : {}),
    ...(assumeCompromised ? { assumeCompromised } : {}),
    ...(revokeUrl ? { revokeUrl } : {}),
    steps: [
      { step: "Invalidate", actions: [ROTATION[rule.id] ?? "Revoke or rotate the credential at whoever issued it.", ...(revokeUrl ? [`Start here: ${revokeUrl}`] : []), ...(assumeCompromised ? ["Treat this as critical. The git remote is on a public forge, so assume the value is already copied."] : []), "Do this first. Everything below can wait; a working key cannot."] },
      { step: "Investigate", actions: ["Read the provider's access, audit and billing logs from the day the value was first committed or published.", "Look for new keys, users, webhooks or deployments that nobody on your team made.", ...(opts.remote ? [`This project has the remote ${opts.remote}. If it is public, or ever was, treat the value as already used by someone else.`] : ["If the project was ever public, treat the value as already used by someone else."])] },
      { step: "Remove", actions: [history, "Rewriting history does not reach forks, clones, caches or mirrors, so it never replaces revoking.", "If a value cannot be revoked at once, make the repository private while you do; that only stops new reads."] },
      { step: "Replace", actions: ["Create the new credential with the fewest permissions and a short life.", "Load it from an environment variable or a secret manager, never from a committed file."] },
      { step: "Prevent", actions: ["Install the pre-commit check: vigilsutra init . --hook", "Turn on the provider's or the host's push protection where it exists.", "Run vigilsutra publish-check before publishing a package or image."] }
    ]
  };
}

export function exposureText(e: Exposure): string {
  const out = [`${e.kind} (${e.ruleId})${e.location ? ` at ${e.location}` : ""}`, ""];
  e.steps.forEach((s, i) => out.push(`${i + 1}. ${s.step}`, ...s.actions.map((a) => `   - ${a}`)));
  out.push("", "VigilSutra did not test this credential and sent nothing anywhere.", "");
  return out.join("\n");
}

/** A private note to whoever owns a leaked credential. It names the place, never the value. */
export function disclosureText(e: Exposure): string {
  return [
    "Subject: Private report: a credential of yours appears to be exposed",
    "",
    "Hello,",
    "",
    `While reviewing code I found what has the format of ${/^[AEIOU]/i.test(e.kind) ? "an" : "a"} ${e.kind} that may belong to you.`,
    `Location: ${e.location ?? "[file and line, or link]"}${e.remote ? ` in ${e.remote}` : ""}`,
    "",
    "I have not used or tested it, and I am not including the value in this message.",
    "Please revoke or rotate it and check your access logs. Deleting the file is not enough: earlier commits and copies keep it.",
    "",
    "I am sending this privately and have not posted it publicly.",
    "",
    "[your name and how to reach you]",
    ""
  ].join("\n");
}
