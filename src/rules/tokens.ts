/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Token formats added after the first secret rules. One table drives the rules, the rotation advice
 * and the scrubbing of excerpts, so a format cannot be detected in one place and shown in another.
 */
export const TOKENS: { id: string; name: string; shape: RegExp; rotate: string; confidence?: "medium" }[] = [
  { id: "VS-SECRET-015", name: "OpenAI API key", shape: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{48}\b)/, rotate: "OpenAI: revoke the key in the dashboard, create a project key with the least access, and review usage." },
  { id: "VS-SECRET-016", name: "Anthropic API key", shape: /\b(sk-ant-[a-z]{3,10}\d\d-[A-Za-z0-9_-]{20,})/, rotate: "Anthropic: delete the key in the console, create a new one and review usage." },
  { id: "VS-SECRET-017", name: "Hugging Face token", shape: /\b(hf_[A-Za-z]{34,})\b/, rotate: "Hugging Face: invalidate the token in the account settings and create a fine-grained one." },
  { id: "VS-SECRET-018", name: "SendGrid API key", shape: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/, rotate: "SendGrid: delete the API key, create a restricted one and review the activity feed." },
  { id: "VS-SECRET-019", name: "Chat webhook URL", shape: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}|https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,}\/[A-Za-z0-9_-]{50,})/, rotate: "Delete the webhook in Slack or Discord and create a new one." },
  { id: "VS-SECRET-020", name: "AWS secret access key", shape: /(?:aws_?secret_?(?:access_?)?key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/i, rotate: "AWS: create a new access key, move workloads to it, then delete the old key and review CloudTrail." },
  { id: "VS-SECRET-021", name: "Twilio API key", shape: /\b(SK[0-9a-f]{32})\b/, rotate: "Twilio: delete the API key and create a new one.", confidence: "medium" },
  { id: "VS-SECRET-022", name: "Mailgun API key", shape: /\b(key-[0-9a-f]{32})\b/, rotate: "Mailgun: rotate the API key and review the logs.", confidence: "medium" },
  { id: "VS-SECRET-023", name: "DigitalOcean token", shape: /\b(do[opr]_v1_[a-f0-9]{64})\b/, rotate: "DigitalOcean: revoke the token and create one with limited scopes." },
  { id: "VS-SECRET-024", name: "PyPI upload token", shape: /\b(pypi-AgE[A-Za-z0-9_-]{50,})/, rotate: "PyPI: remove the token, publish with a trusted publisher, and review recent releases." },
  { id: "VS-SECRET-025", name: "Shopify access token", shape: /\b(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})\b/, rotate: "Shopify: rotate the app credentials in the admin." },
  { id: "VS-SECRET-026", name: "Stripe webhook signing secret", shape: /\b(whsec_[A-Za-z0-9]{32,})\b/, rotate: "Stripe: roll the signing secret of the webhook endpoint." },
  { id: "VS-SECRET-027", name: "Telegram bot token", shape: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/, rotate: "Telegram: revoke the token with BotFather." },
  { id: "VS-SECRET-028", name: "Supabase secret key", shape: /\b(sb_secret_[A-Za-z0-9_-]{20,})\b/, rotate: "Supabase: revoke the secret key in the project API settings and create a new one." },
  { id: "VS-SECRET-029", name: "Cloudflare API token", shape: /\b(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN)\b["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{40})\b/, rotate: "Cloudflare: roll the API token and review the audit log." }
];
