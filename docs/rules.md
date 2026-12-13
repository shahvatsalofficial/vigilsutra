# Rules (version 1.21.0)

Generated from the rule definitions by `node docs/gen-rules.mjs > docs/rules.md`. CWE ids are orientation only; no standards control mapping is asserted (mapping unverified).

| ID | Title | Severity | Confidence | Status | Maturity | Specialist | CWE |
|---|---|---|---|---|---|---|---|
| VS-SECRET-015 | OpenAI API key in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-016 | Anthropic API key in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-017 | Hugging Face token in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-018 | SendGrid API key in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-019 | Chat webhook URL in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-020 | AWS secret access key in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-021 | Twilio API key in source | high | medium | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-022 | Mailgun API key in source | high | medium | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-023 | DigitalOcean token in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-024 | PyPI upload token in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-025 | Shopify access token in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-026 | Stripe webhook signing secret in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-027 | Telegram bot token in source | high | high | potential | beta | SecretWatch | CWE-798 |
| VS-SECRET-028 | Supabase secret key in source | high | high | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-029 | Cloudflare API token in source | high | high | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-013 | Password inside a URL | high | medium | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-014 | Password in a netrc file | high | high | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-001 | AWS access key ID in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-SECRET-002 | Private key material committed | critical | high | confirmed | stable | SecretWatch | CWE-321, CWE-798 |
| VS-SECRET-003 | GitHub token in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-SECRET-004 | Hardcoded credential assigned to a secret-named variable | medium | medium | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-005 | Slack token in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-SECRET-006 | Tracked environment file with a secret value | medium | medium | potential | stable | SecretWatch | CWE-312, CWE-798 |
| VS-SECRET-007 | JSON Web Token in source | medium | medium | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-008 | npm access token in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-SECRET-009 | Stripe secret key in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-SECRET-010 | Google API key in source | high | medium | potential | stable | SecretWatch | CWE-798 |
| VS-SECRET-011 | Azure storage account key in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-SECRET-012 | GitLab personal access token in source | high | high | confirmed | stable | SecretWatch | CWE-798 |
| VS-K8S-008 | Workload image has no fixed tag | low | high | potential | stable | ContainerGuard | CWE-829 |
| VS-K8S-009 | Workload does not make its filesystem read-only | low | medium | potential | stable | ContainerGuard | CWE-732 |
| VS-K8S-010 | Service account token mounted on purpose | low | high | potential | stable | ContainerGuard | CWE-522 |
| VS-K8S-011 | Secret written as a plain environment value | medium | medium | potential | stable | ContainerGuard | CWE-798 |
| VS-K8S-012 | LoadBalancer service open to every address | low | medium | potential | stable | ContainerGuard | CWE-284 |
| VS-K8S-013 | Binding grants cluster-admin | high | high | potential | stable | ContainerGuard | CWE-269 |
| VS-IAC-006 | CloudFormation or Bicep resource open to the internet | high | medium | potential | stable | InfraGuard | CWE-284, CWE-732 |
| VS-CICD-006 | Reusable workflow receives every secret | medium | high | potential | stable | PipelineGuard | CWE-250 |
| VS-CICD-007 | Untrusted input written to GITHUB_ENV or GITHUB_PATH | high | medium | potential | stable | PipelineGuard | CWE-74 |
| VS-CICD-008 | Pull request workflow runs on a self-hosted runner | medium | medium | potential | stable | PipelineGuard | CWE-829 |
| VS-CICD-009 | Privileged workflow_run downloads an artifact | medium | medium | potential | stable | PipelineGuard | CWE-829, CWE-345 |
| VS-CICD-010 | Privileged workflow keeps checkout credentials | medium | medium | potential | stable | PipelineGuard | CWE-522 |
| VS-CICD-005 | Workflow does not limit token permissions | low | high | potential | stable | PipelineGuard | CWE-250 |
| VS-K8S-007 | Workload sets no resource limits | low | medium | potential | stable | ContainerGuard | CWE-770 |
| VS-DB-001 | Database accepts connections without a password | high | high | potential | stable | InfraGuard | CWE-306 |
| VS-DB-002 | Database or search engine security switched off | high | medium | potential | stable | InfraGuard | CWE-306 |
| VS-IAC-004 | Database or storage exposed publicly | high | high | potential | stable | InfraGuard | CWE-284 |
| VS-IAC-005 | Access granted to everyone | high | medium | potential | stable | InfraGuard | CWE-732 |
| VS-K8S-004 | Pod mounts a host path | medium | high | potential | stable | ContainerGuard | CWE-668 |
| VS-K8S-005 | Container adds a dangerous Linux capability | high | medium | potential | stable | ContainerGuard | CWE-250 |
| VS-K8S-006 | RBAC role grants a wildcard | high | high | potential | stable | ContainerGuard | CWE-269 |
| VS-COMPOSE-001 | Compose service has host-level access | high | high | confirmed | stable | ContainerGuard | CWE-250 |
| VS-CICD-001 | GitHub Action not pinned to a commit SHA | low | high | potential | stable | PipelineGuard | CWE-829 |
| VS-CICD-002 | Privileged workflow checks out pull-request code | high | medium | potential | stable | PipelineGuard | CWE-829, CWE-94 |
| VS-CICD-003 | Workflow grants write-all permissions | medium | high | confirmed | stable | PipelineGuard | CWE-250, CWE-732 |
| VS-CICD-004 | Untrusted GitHub context interpolated into a script step | high | medium | potential | stable | PipelineGuard | CWE-78, CWE-77 |
| VS-DOCKER-001 | Container runs as root | medium | high | confirmed | stable | ContainerGuard | CWE-250 |
| VS-DOCKER-002 | Base image uses :latest or no tag | low | high | confirmed | stable | ContainerGuard | CWE-829 |
| VS-DOCKER-003 | Remote script piped into a shell during build | medium | medium | potential | stable | ContainerGuard | CWE-494 |
| VS-DOCKER-004 | ADD downloads a remote file without a checksum | medium | high | potential | beta | ContainerGuard | CWE-494 |
| VS-DOCKER-005 | Files made writable by everyone | low | high | potential | beta | ContainerGuard | CWE-732 |
| VS-DOCKER-006 | sudo used in the image build | low | medium | potential | beta | ContainerGuard | CWE-250 |
| VS-DOCKER-007 | Image defines no health check | info | high | potential | beta | ContainerGuard | CWE-693 |
| VS-K8S-001 | Kubernetes container runs privileged | high | high | confirmed | stable | ContainerGuard | CWE-250 |
| VS-K8S-002 | Pod shares host network, PID or IPC namespace | high | high | confirmed | stable | ContainerGuard | CWE-653 |
| VS-K8S-003 | Container allows privilege escalation or runs as root | medium | high | confirmed | stable | ContainerGuard | CWE-250 |
| VS-IAC-001 | Security group or firewall open to the whole internet | medium | medium | potential | stable | InfraGuard | CWE-284 |
| VS-IAC-002 | Public-read or public-write storage ACL | high | high | confirmed | stable | InfraGuard | CWE-732 |
| VS-IAC-003 | IAM policy with wildcard action | high | medium | potential | stable | InfraGuard | CWE-269, CWE-732 |
| VS-DB-003 | Database listens on every network address | medium | medium | potential | beta | InfraGuard | CWE-284, CWE-668 |
| VS-DB-004 | Database connection without verified TLS | medium | medium | potential | beta | InfraGuard | CWE-319, CWE-295 |
| VS-DB-005 | Database uses a default or trivial password | high | high | potential | beta | InfraGuard | CWE-1392, CWE-521 |
| VS-DB-006 | Data access rules allow everyone | high | medium | potential | beta | InfraGuard | CWE-284, CWE-862 |
| VS-DB-007 | SQL grant of every privilege to everyone | high | high | potential | beta | InfraGuard | CWE-269, CWE-732 |
| VS-IAC-013 | Cloudflare zone allows weak or no encryption | medium | high | potential | beta | InfraGuard | CWE-319, CWE-326 |
| VS-IAC-007 | Encryption switched off | medium | high | potential | beta | InfraGuard | CWE-311 |
| VS-IAC-008 | Audit logging, backup or deletion protection switched off | low | high | potential | beta | InfraGuard | CWE-778 |
| VS-IAC-009 | Instance metadata service version 1 allowed | medium | high | potential | beta | InfraGuard | CWE-918 |
| VS-IAC-010 | Long-lived access key created by infrastructure code | medium | high | potential | beta | InfraGuard | CWE-798, CWE-522 |
| VS-IAC-011 | Kubernetes API reachable from the internet | medium | medium | potential | beta | InfraGuard | CWE-284 |
| VS-IAC-012 | Cloud resource allows every web origin | low | medium | potential | beta | InfraGuard | CWE-942 |
| VS-IAC-014 | Cloud snapshot or machine image is public | high | medium | potential | stable | InfraGuard | CWE-284 |
| VS-IAC-015 | Object versioning can be deleted without a second factor | medium | medium | potential | stable | InfraGuard | CWE-308 |
| VS-IAC-016 | Workload uses the default service account | medium | medium | potential | stable | InfraGuard | CWE-250 |
| VS-IAC-017 | Cloudflare firewall allows every address | medium | medium | potential | stable | InfraGuard | CWE-284 |
| VS-IAC-018 | Warehouse grants access to every account | high | medium | potential | stable | InfraGuard | CWE-284 |
| VS-CODE-013 | Request data reaches a shell or SQL call (Go, Java, Kotlin, PHP, Ruby, C#) | high | medium | potential | stable | CodeGuard | CWE-78, CWE-89 |
| VS-CODE-001 | Dynamic code execution (eval / new Function / exec) | high | medium | potential | stable | CodeGuard | CWE-95 |
| VS-CODE-002 | Shell command built from a dynamic string | high | medium | potential | stable | CodeGuard | CWE-78 |
| VS-CODE-003 | Insecure deserialization (pickle / unsafe YAML) | high | medium | potential | stable | CodeGuard | CWE-502 |
| VS-CODE-004 | SQL query built with string concatenation or interpolation | high | medium | potential | stable | CodeGuard | CWE-89 |
| VS-CODE-005 | TLS certificate verification disabled | high | high | confirmed | stable | CodeGuard | CWE-295 |
| VS-CODE-006 | Weak hash algorithm (MD5 / SHA-1) | low | low | potential | stable | CodeGuard | CWE-327 |
| VS-CODE-007 | Raw HTML sink (innerHTML / dangerouslySetInnerHTML) | medium | low | potential | stable | CodeGuard | CWE-79 |
| VS-CODE-008 | Request data used as a database query (NoSQL injection) | high | medium | potential | stable | CodeGuard | CWE-943 |
| VS-CODE-009 | Request data used as a file path (path traversal) | high | medium | potential | stable | CodeGuard | CWE-22 |
| VS-CODE-010 | Request data used as an outbound URL (SSRF) | high | medium | potential | stable | CodeGuard | CWE-918 |
| VS-CODE-011 | Redirect target taken from the request (open redirect) | medium | medium | potential | stable | CodeGuard | CWE-601 |
| VS-CODE-012 | Session cookie protection switched off | medium | medium | potential | stable | CodeGuard | CWE-1004, CWE-614 |
| VS-CODE-020 | Request data merged into an object (prototype pollution) | high | medium | potential | stable | CodeGuard | CWE-1321 |
| VS-CODE-014 | Predictable random number used for a secret | medium | medium | potential | stable | CodeGuard | CWE-338 |
| VS-CODE-015 | JWT signature is not checked | high | medium | potential | stable | CodeGuard | CWE-347 |
| VS-CODE-016 | Debug mode or any-host setting enabled | medium | medium | potential | stable | CodeGuard | CWE-489 |
| VS-CODE-017 | Untrusted object deserialization (PHP, Java, Kotlin, Ruby) | high | medium | potential | stable | CodeGuard | CWE-502 |
| VS-CODE-018 | XML parser resolves external entities | high | medium | potential | stable | CodeGuard | CWE-611 |
| VS-CODE-019 | Shell command built from a variable (Go, Ruby) | high | medium | potential | stable | CodeGuard | CWE-78 |
| VS-AGENT-004 | Hidden Unicode characters in code or agent instructions | medium | high | potential | stable | AgentShield | CWE-1007 |
| VS-AGENT-001 | Instruction file tries to override agent safety or scope | medium | low | potential | stable | AgentShield | CWE-1427 |
| VS-AGENT-002 | Agent configuration disables permission prompts | high | medium | potential | stable | AgentShield | CWE-250 |
| VS-AGENT-003 | MCP server launched via unpinned remote package | low | medium | potential | stable | AgentShield | CWE-829 |
| VS-AGENT-005 | Editor or agent configuration runs a command when the project is opened | medium | medium | potential | beta | AgentShield | CWE-829 |
| VS-PRIV-001 | Possible personal data or credential written to logs | medium | low | potential | stable | PrivacyLens | CWE-532 |
| VS-PRIV-002 | Third-party analytics or tracking SDK referenced | info | medium | informational | stable | PrivacyLens |  |
| VS-PROC-001 | No security policy file found | info | high | informational | stable | Prime |  |
| VS-SUPPLY-001 | Dependency fetched over an unauthenticated URL | high | high | confirmed | stable | SupplyWatch | CWE-829 |
| VS-SUPPLY-002 | Dependency version is a wildcard | medium | medium | potential | stable | SupplyWatch | CWE-829 |
| VS-SUPPLY-003 | Install script downloads code | medium | medium | potential | stable | SupplyWatch | CWE-829 |
| VS-SUPPLY-005 | Install script uses a worm-style loader or reads credential files | high | medium | potential | beta | SupplyWatch | CWE-506 |
| VS-SUPPLY-007 | Installed package index looks replaced | high | low | potential | stable | SupplyWatch | CWE-506 |
| VS-SUPPLY-008 | Dependency was published inside the minimum release age | medium | medium | potential | stable | SupplyWatch | CWE-829 |
| VS-SUPPLY-006 | Installed package holds a file named by an attack campaign | high | low | potential | beta | SupplyWatch | CWE-506 |
| VS-EOL-001 | Runtime, image or framework is past end of life | medium | medium | potential | beta | SupplyWatch | CWE-1104 |
| VS-EOL-002 | Runtime, image or framework reaches end of life soon | low | medium | potential | beta | SupplyWatch | CWE-1104 |
| VS-EXT-001 | Result imported from another tool | medium | low | potential | beta | SupplyWatch |  |
| VS-SUPPLY-004 | Dependency version matches a recorded advisory | high | high | potential | stable | SupplyWatch | CWE-1395 |

## Details

### VS-SECRET-015: OpenAI API key in source

A string with the format of an OpenAI API key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-016: Anthropic API key in source

A string with the format of an Anthropic API key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-017: Hugging Face token in source

A string with the format of a Hugging Face token is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-018: SendGrid API key in source

A string with the format of a SendGrid API key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-019: Chat webhook URL in source

A string with the format of a Chat webhook URL is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-020: AWS secret access key in source

A string with the format of an AWS secret access key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-021: Twilio API key in source

A string with the format of a Twilio API key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-022: Mailgun API key in source

A string with the format of a Mailgun API key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-023: DigitalOcean token in source

A string with the format of a DigitalOcean token is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-024: PyPI upload token in source

A string with the format of a PyPI upload token is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-025: Shopify access token in source

A string with the format of a Shopify access token is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-026: Stripe webhook signing secret in source

A string with the format of a Stripe webhook signing secret is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-027: Telegram bot token in source

A string with the format of a Telegram bot token is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-028: Supabase secret key in source

A string with the format of a Supabase secret key is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-029: Cloudflare API token in source

A string with the format of a Cloudflare API token is committed. The match proves the format, not that it is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked values and made-up examples that follow the real format.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-013: Password inside a URL

A URL of the form `scheme://user:password@host` is committed, including in `.git-credentials` files and connection strings.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Examples with made-up passwords, and local development databases.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-014: Password in a netrc file

A `.netrc` file with a password is committed. Tools read it to sign in without asking.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Anonymous access entries with a placeholder password.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-001: AWS access key ID in source

A string matching the AWS access key ID format (AKIA + 16 characters) is committed. The match proves the format, not that the key is live.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** AWS documentation example keys and deliberately fake test values. Rotate anyway if unsure.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-002: Private key material committed

A PEM private key header is present, which means key material is stored in the repository.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Documentation that quotes only the header line, or intentionally public test fixtures. Check that the body follows the header.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/321.html
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-003: GitHub token in source

A string matching a GitHub personal access or app token format is committed. The match proves the format, not that the token is still valid.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked tokens and obviously fake test strings.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-004: Hardcoded credential assigned to a secret-named variable

A variable or key named like a password, secret, token or API key is assigned a non-placeholder string literal.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Test data, example config, i18n labels. Values that look like placeholders, environment lookups or templates are skipped.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-005: Slack token in source

A string matching a Slack token format (xox?-…) is committed.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked or fake tokens in tests.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-006: Tracked environment file with a secret value

A `.env` file (not an example, sample, or template) contains a secret-named variable with a non-placeholder value. File contents are not echoed. When a git index is present, environment files that are not listed in it are not read. When there is no usable git index, the file is still reviewed.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Placeholder values and non-secret settings. `.env.example`, `.env.sample`, and `.env.template` are left to VS-SECRET-004, which reports values that look real. A local `.env` that git does not track is not a finding.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/312.html
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-007: JSON Web Token in source

A string with the three-part JWT compact shape (header.payload.signature) is committed. The match proves the shape, not that the token is still accepted.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Documentation samples and tokens that were already revoked. Public, non-sensitive sample tokens still look the same.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-008: npm access token in source

A string matching an npm access token (npm_ plus 36 or more token characters) is committed.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked tokens and values that only share the npm_ prefix.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-009: Stripe secret key in source

A string matching a Stripe secret or restricted key (sk_live_, sk_test_, rk_live_, rk_test_) is committed.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked keys. Publishable keys (pk_) are not matched.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-010: Google API key in source

A string matching a Google API key (AIza plus 35 characters) is committed. The match proves the shape, not which API it can call.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Keys restricted to a public client and already-rotated keys. Restrict or rotate if the repository was shared.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-011: Azure storage account key in source

An Azure Storage connection string contains an AccountKey value.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Documentation that shows the AccountKey name with a placeholder shorter than 40 characters.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-SECRET-012: GitLab personal access token in source

A string matching a GitLab personal access token (glpat-) is committed.

- **Fix:** Treat the credential as compromised: revoke or rotate it at the issuer first, then remove it from the repository and load it from an environment variable or secret manager. Deleting it from the latest commit does not remove it from git history.
- **Verify:** Re-run `vigilsutra audit` after removing the value; then confirm the credential was rotated at the issuer and review git history for earlier exposure.
- **False positives:** Revoked tokens.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-K8S-008: Workload image has no fixed tag

A container image without a tag, or with `latest`, can change between deployments.

- **Fix:** Pin a version tag, and for production a digest (`image@sha256:…`).
- **Verify:** Every image names a version or digest.
- **False positives:** Local development manifests.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-K8S-009: Workload does not make its filesystem read-only

No `readOnlyRootFilesystem: true` appears in the workload, so a compromised process can change files in the container.

- **Fix:** Add a `securityContext` with `readOnlyRootFilesystem: true` and mount writable folders explicitly.
- **Verify:** The workload runs with a read-only root filesystem.
- **False positives:** Applications that must write to their image. The check looks at each manifest, not each container.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-K8S-010: Service account token mounted on purpose

`automountServiceAccountToken: true` places a cluster credential in the pod.

- **Fix:** Set it to `false` unless the workload calls the Kubernetes API.
- **Verify:** The setting is false, or the need is documented.
- **False positives:** Controllers and operators that use the API.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/522.html

### VS-K8S-011: Secret written as a plain environment value

A container environment variable with a secret-like name has its value in the manifest.

- **Fix:** Use `valueFrom.secretKeyRef` or an external secret manager, and rotate the exposed value.
- **Verify:** The manifest references a secret and holds no value.
- **False positives:** Names that only point to a file or another resource.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/798.html

### VS-K8S-012: LoadBalancer service open to every address

A `LoadBalancer` service without `loadBalancerSourceRanges` usually accepts connections from anywhere.

- **Fix:** List the allowed ranges, or put the service behind an ingress with access control.
- **Verify:** Only the listed ranges can connect.
- **False positives:** Public web entry points, or ranges enforced by cloud annotations or firewalls.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-K8S-013: Binding grants cluster-admin

A role binding gives `cluster-admin`, which controls the whole cluster.

- **Fix:** Create a role with only the permissions the subject needs.
- **Verify:** No application account is bound to `cluster-admin`.
- **False positives:** Bindings for cluster operators.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/269.html

### VS-IAC-006: CloudFormation or Bicep resource open to the internet

A security group, network rule or storage setting allows public access.

- **Fix:** Restrict source ranges and turn public storage access off.
- **Verify:** The deployed resource refuses public access.
- **False positives:** Public web ports and buckets that are meant to be public.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-CICD-006: Reusable workflow receives every secret

`secrets: inherit` passes all repository and organisation secrets to the called workflow.

- **Fix:** Pass only the secrets the called workflow needs, by name.
- **Verify:** No `secrets: inherit` remains and the called workflow still runs.
- **False positives:** A reusable workflow in the same repository that needs most secrets.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-CICD-007: Untrusted input written to GITHUB_ENV or GITHUB_PATH

An event field is written to the environment or path file, so a crafted value can set variables or put a program on the path for later steps.

- **Fix:** Do not write event data to these files. Pass it through `env:` to the one step that needs it.
- **Verify:** The write is removed or uses a validated value.
- **False positives:** Fields that GitHub limits to safe characters, such as numbers.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/74.html

### VS-CICD-008: Pull request workflow runs on a self-hosted runner

A pull request can run its code on your own machine, which keeps state between jobs. On a public repository anyone can open one.

- **Fix:** Use hosted runners for pull requests, or ephemeral runners with approval required for outside contributors.
- **Verify:** Pull request jobs no longer select a self-hosted runner.
- **False positives:** Private repositories where every contributor is trusted.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-CICD-009: Privileged workflow_run downloads an artifact

A `workflow_run` workflow has secrets and a write token, while the artifact it downloads was built by an untrusted run.

- **Fix:** Treat the artifact as untrusted: extract it into an empty folder, validate its content, and never execute it.
- **Verify:** The artifact is validated before use, or the download is removed.
- **False positives:** Artifacts that are only read as data and validated.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html
- **Reference:** https://cwe.mitre.org/data/definitions/345.html

### VS-CICD-010: Privileged workflow keeps checkout credentials

`actions/checkout` stores the token in the git configuration by default. In a privileged workflow, later steps can read it.

- **Fix:** Set `persist-credentials: false` on the checkout step.
- **Verify:** The checkout step sets `persist-credentials: false`.
- **False positives:** Jobs that push to the repository and run no outside code.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/522.html

### VS-CICD-005: Workflow does not limit token permissions

The workflow declares no `permissions`, so its token gets the repository default, which may include write access.

- **Fix:** Add `permissions: contents: read` at the top level and grant more to single jobs only where needed.
- **Verify:** The workflow declares `permissions` and still passes.
- **False positives:** Repositories whose default token permission is already read-only.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-K8S-007: Workload sets no resource limits

No `limits` appear in the manifest, so one container can use all the CPU or memory of a node.

- **Fix:** Set memory and CPU requests and limits for each container.
- **Verify:** `kubectl describe pod` shows limits.
- **False positives:** Clusters that apply defaults with a LimitRange. The check looks at each manifest, not each container.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/770.html

### VS-DB-001: Database accepts connections without a password

A setting lets a database accept logins with no password (PostgreSQL `trust`, or an allowed empty MySQL or MariaDB password).

- **Fix:** Require a password from a secret store and use `scram-sha-256` for PostgreSQL.
- **Verify:** A connection without a password is refused.
- **False positives:** Throw-away databases in local development or CI that no other host can reach.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/306.html

### VS-DB-002: Database or search engine security switched off

Redis protected mode, Elasticsearch or OpenSearch security, or MongoDB authorization is disabled.

- **Fix:** Enable authentication and bind the service to a private network.
- **Verify:** An unauthenticated request is refused.
- **False positives:** Local development setups that no other host can reach.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/306.html

### VS-IAC-004: Database or storage exposed publicly

A Terraform setting makes a database publicly accessible, or turns off a block on public storage access.

- **Fix:** Keep databases in private networks and leave public access blocks enabled.
- **Verify:** The plan shows public access disabled.
- **False positives:** Buckets or databases that are public by documented design.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-IAC-005: Access granted to everyone

A policy grants access to `*`, `allUsers` or `allAuthenticatedUsers`.

- **Fix:** Name the accounts, roles or service principals that need access, or add a restricting condition.
- **Verify:** The grant names specific principals.
- **False positives:** Public website objects, and statements narrowed by a condition. Check the condition.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-K8S-004: Pod mounts a host path

A `hostPath` volume exposes files of the node to the pod. A writable or sensitive path lets a compromised container take over the node.

- **Fix:** Use a persistent volume, ConfigMap or emptyDir. If a node agent needs the path, mount it read-only and as narrowly as possible.
- **Verify:** No `hostPath` volume remains, or the exception is documented and read-only.
- **False positives:** Node agents such as log collectors that must read one specific path.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/668.html

### VS-K8S-005: Container adds a dangerous Linux capability

Adding `ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE` or `NET_ADMIN` gives the container powers close to root on the host.

- **Fix:** Drop all capabilities and add only a narrow one the workload is shown to need.
- **Verify:** The capability is gone from `add` or `cap_add` and the workload still runs.
- **False positives:** Network and storage agents that need the capability.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-K8S-006: RBAC role grants a wildcard

A Role or ClusterRole lists `*` as a verb or resource, which grants far more than a workload needs.

- **Fix:** List the exact verbs and resources, and prefer a namespaced Role.
- **Verify:** No `*` remains in `verbs` or `resources`.
- **False positives:** Cluster administration roles that are bound only to operators.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/269.html

### VS-COMPOSE-001: Compose service has host-level access

`privileged: true`, host network or PID mode, or a mounted Docker socket lets the service control the host.

- **Fix:** Remove the setting. If a tool needs the Docker API, put a filtering proxy in front of the socket.
- **Verify:** The setting is gone and the service still starts.
- **False positives:** Local development tools that manage containers by design.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-CICD-001: GitHub Action not pinned to a commit SHA

A third-party action is referenced by a mutable tag or branch. If the tag is moved or the publisher is compromised, the workflow runs attacker-controlled code.

- **Fix:** Pin third-party actions to a full 40-character commit SHA and keep a trailing comment with the version. Use Dependabot or Renovate to update pins.
- **Verify:** Every `uses:` line for a non-local action ends in @<40 hex>.
- **False positives:** First-party `actions/*` references are lower risk; local `./` actions and Docker digests are skipped.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-CICD-002: Privileged workflow checks out pull-request code

A workflow triggered by `pull_request_target` or `workflow_run` runs with repository secrets and a write token. Checking out the PR head and then running its code lets an outside contributor execute code with those privileges.

- **Fix:** Use `pull_request` for untrusted code. If `pull_request_target` is required, do not check out or execute PR-controlled content, and keep permissions minimal.
- **Verify:** Confirm no step after the checkout executes files from the PR head, or remove the head checkout.
- **False positives:** Workflows that check out the PR head but never build, run or source it (for example, labelling only).
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html
- **Reference:** https://cwe.mitre.org/data/definitions/94.html

### VS-CICD-003: Workflow grants write-all permissions

`permissions: write-all` gives every job a token that can modify repository contents, packages and more.

- **Fix:** Declare `permissions: contents: read` at the top level and grant additional scopes per job only where required.
- **Verify:** No `write-all` remains and the workflow still passes.
- **False positives:** None expected; the setting is explicit.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-CICD-004: Untrusted GitHub context interpolated into a script step

Attacker-controlled fields (PR title/body, branch name, issue or comment text) are expanded directly inside a `run:` or `actions/github-script` script. A crafted value can inject commands.

- **Fix:** Pass the value through an environment variable (`env: TITLE: ${{ github.event.pull_request.title }}`) and reference it as `"$TITLE"` in the script.
- **Verify:** The expression no longer appears inside a `run:` body.
- **False positives:** Fields restricted by GitHub to safe characters. Only matches inside run blocks are reported when detectable; verify context.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/78.html
- **Reference:** https://cwe.mitre.org/data/definitions/77.html

### VS-DOCKER-001: Container runs as root

The final stage sets no USER, or its last USER is root, so the image runs as root. A compromise of the app gives root inside the container.

- **Fix:** Create an unprivileged user and add `USER <name>` before the final CMD/ENTRYPOINT.
- **Verify:** `docker run --rm <image> id -u` returns a non-zero UID.
- **False positives:** Images intentionally run as root for tooling or build-only stages.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-DOCKER-002: Base image uses :latest or no tag

An unpinned base image changes without notice, which breaks reproducibility and can pull in vulnerable or malicious content.

- **Fix:** Pin to a specific version and, for production, an image digest (`image@sha256:…`).
- **Verify:** Every FROM line has an explicit tag or digest.
- **False positives:** `FROM scratch` and references to earlier build stages are skipped.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-DOCKER-003: Remote script piped into a shell during build

`curl|sh` or `wget|sh` executes whatever the remote server returns at build time, with no integrity check.

- **Fix:** Download to a file, verify a pinned checksum or signature, then execute. Prefer the distribution's package manager.
- **Verify:** No `| sh` / `| bash` remains; a checksum verification step precedes execution.
- **False positives:** Installers from a source you control and trust. Still no integrity verification.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/494.html

### VS-DOCKER-004: ADD downloads a remote file without a checksum

`ADD` with a URL puts whatever the server returns into the image.

- **Fix:** Add `--checksum=sha256:…`, or download in a `RUN` step and verify the file.
- **Verify:** Every remote ADD names a checksum.
- **False positives:** Servers you control, still without an integrity check.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/494.html

### VS-DOCKER-005: Files made writable by everyone

`chmod 777` lets every user in the container change the files.

- **Fix:** Give ownership to the application user and the narrowest mode.
- **Verify:** No world-writable mode remains.
- **False positives:** Temporary files removed in the same step.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-DOCKER-006: sudo used in the image build

A build step uses `sudo`, which suggests the image keeps a way to become root.

- **Fix:** Run the step as root before switching `USER`, and do not install sudo.
- **Verify:** No sudo call remains.
- **False positives:** Development images where a person needs sudo.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-DOCKER-007: Image defines no health check

No `HEALTHCHECK` instruction, so the container engine cannot tell whether the service works.

- **Fix:** Add a `HEALTHCHECK`, or `HEALTHCHECK NONE` when the orchestrator checks health itself.
- **Verify:** `docker inspect` shows a health check or NONE.
- **False positives:** Kubernetes, which uses its own probes, and one-off command line images.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/693.html

### VS-K8S-001: Kubernetes container runs privileged

`privileged: true` gives the container nearly all host capabilities and device access, so a container escape is trivial.

- **Fix:** Remove `privileged: true`. Add only the specific capabilities needed and set `allowPrivilegeEscalation: false`.
- **Verify:** Manifest has no `privileged: true`; workload still starts.
- **False positives:** Node-level system agents (CNI, storage drivers) that genuinely require it; keep them isolated.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-K8S-002: Pod shares host network, PID or IPC namespace

hostNetwork, hostPID or hostIPC removes namespace isolation between the pod and the node.

- **Fix:** Remove the host namespace flags unless the workload is a vetted node agent.
- **Verify:** Flags removed; workload tested.
- **False positives:** Node-level infrastructure agents.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/653.html

### VS-K8S-003: Container allows privilege escalation or runs as root

`allowPrivilegeEscalation: true`, `runAsUser: 0` or `runAsNonRoot: false` is set explicitly.

- **Fix:** Set `allowPrivilegeEscalation: false`, `runAsNonRoot: true` and a non-zero `runAsUser`.
- **Verify:** securityContext shows the hardened values and the pod is Running.
- **False positives:** Images that cannot run unprivileged; document the exception.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-IAC-001: Security group or firewall open to the whole internet

A Terraform rule allows 0.0.0.0/0, ::/0 or an Azure `*`/`Internet` source. Open ingress to administrative or database ports exposes them to internet scanning and attack.

- **Fix:** Restrict CIDR ranges to known addresses or place the service behind a load balancer, VPN or bastion.
- **Verify:** Ingress CIDRs are restricted or documented as intentionally public.
- **False positives:** Intentionally public web ports (80/443) and egress rules. Review the port and direction.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-IAC-002: Public-read or public-write storage ACL

A storage bucket ACL is set to a public canned ACL, exposing objects to anyone.

- **Fix:** Use `private`, enable block-public-access, and serve public assets through a CDN with origin access control.
- **Verify:** ACL is private and public access block is enabled.
- **False positives:** Buckets deliberately serving public static assets with no sensitive content.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-IAC-003: IAM policy with wildcard action

An IAM statement allows `*` actions, which grants administrator-level power to whoever assumes the role.

- **Fix:** List only the actions the workload needs and scope resources to specific ARNs.
- **Verify:** Wildcard replaced with an explicit action list.
- **False positives:** Deny statements and break-glass roles that are tightly controlled. Check Effect.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/269.html
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-DB-003: Database listens on every network address

A database, cache, search or queue server is set to listen on all interfaces, or its port is published to every address of the host.

- **Fix:** Bind to a private address, publish as `127.0.0.1:port:port`, or remove the published port.
- **Verify:** The port is not reachable from other networks.
- **False positives:** Servers protected by a firewall or running only inside a private container network.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/284.html
- **Reference:** https://cwe.mitre.org/data/definitions/668.html

### VS-DB-004: Database connection without verified TLS

A connection setting turns TLS off or accepts any server certificate, so traffic can be read or redirected.

- **Fix:** Require TLS and verify the server certificate, for example `sslmode=verify-full`.
- **Verify:** The client connects with TLS and rejects an unknown certificate.
- **False positives:** Connections that never leave the host.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/319.html
- **Reference:** https://cwe.mitre.org/data/definitions/295.html

### VS-DB-005: Database uses a default or trivial password

A database or queue is configured with a vendor default, a very common or an empty password.

- **Fix:** Generate a long random password, keep it in a secret store and change it on any server that used the old one.
- **Verify:** The old password is refused.
- **False positives:** Throw-away databases in local development that no other host can reach. CI workflow service containers are skipped.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/1392.html
- **Reference:** https://cwe.mitre.org/data/definitions/521.html

### VS-DB-006: Data access rules allow everyone

Firebase or Firestore rules grant access without a condition, or row level security is switched off in a migration.

- **Fix:** Require authentication and check ownership in every rule; keep row level security enabled.
- **Verify:** An unauthenticated request is refused.
- **False positives:** Collections or tables that hold only public data.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/284.html
- **Reference:** https://cwe.mitre.org/data/definitions/862.html

### VS-DB-007: SQL grant of every privilege to everyone

A migration grants all privileges to `PUBLIC`, or on every database to an account that may connect from any host.

- **Fix:** Grant only the needed privileges to a named role and restrict the account's host.
- **Verify:** The grant names a role and lists privileges.
- **False positives:** Disposable test databases.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/269.html
- **Reference:** https://cwe.mitre.org/data/definitions/732.html

### VS-IAC-013: Cloudflare zone allows weak or no encryption

A Cloudflare setting turns TLS off, leaves the connection to the origin unverified or unencrypted, or accepts TLS 1.0 or 1.1.

- **Fix:** Use `ssl = "strict"` and a minimum TLS version of 1.2.
- **Verify:** The zone shows Full (strict) and TLS 1.2 or later.
- **False positives:** A zone that serves only a static redirect.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/319.html
- **Reference:** https://cwe.mitre.org/data/definitions/326.html

### VS-IAC-007: Encryption switched off

A cloud resource turns off encryption at rest or in transit, or allows plain HTTP to storage.

- **Fix:** Enable encryption and HTTPS only.
- **Verify:** The plan shows encryption enabled.
- **False positives:** Resources that hold only public data.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/311.html

### VS-IAC-008: Audit logging, backup or deletion protection switched off

A resource turns off audit logging, backups, point in time recovery or protection against deletion.

- **Fix:** Enable the setting, at least in production.
- **Verify:** The plan shows the protection enabled.
- **False positives:** Short-lived test environments.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/778.html

### VS-IAC-009: Instance metadata service version 1 allowed

Version 1 of the metadata service answers without a session token, so a request forgery flaw can steal the instance credentials.

- **Fix:** Require tokens (`http_tokens = "required"`).
- **Verify:** A metadata request without a token is refused.
- **False positives:** Old software that cannot use version 2.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/918.html

### VS-IAC-010: Long-lived access key created by infrastructure code

The template creates a permanent access key, which is also stored in the state or stack output.

- **Fix:** Use roles, workload identity or short-lived tokens.
- **Verify:** No key resource remains.
- **False positives:** A system outside the cloud that supports no other login.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/798.html
- **Reference:** https://cwe.mitre.org/data/definitions/522.html

### VS-IAC-011: Kubernetes API reachable from the internet

A managed cluster exposes its API endpoint publicly without a list of allowed addresses, or private mode is off.

- **Fix:** Use a private endpoint or list the allowed address ranges.
- **Verify:** The endpoint refuses other addresses.
- **False positives:** Ranges restricted elsewhere, such as in another module.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-IAC-012: Cloud resource allows every web origin

A cross-origin rule of a bucket, API or function allows `*`.

- **Fix:** List the origins that need access.
- **Verify:** Other origins are refused.
- **False positives:** Public read-only assets and APIs.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/942.html

### VS-IAC-014: Cloud snapshot or machine image is public

A snapshot, machine image or AMI is marked public, so anyone can copy the disk.

- **Fix:** Keep the snapshot private. Share it only with the accounts that need it.
- **Verify:** The snapshot or image is not listed as public.
- **False positives:** A public image that is meant to be published, with no private data on the disk.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-IAC-015: Object versioning can be deleted without a second factor

Versioning is on, but MFA delete is off, so one stolen key can remove every version.

- **Fix:** Set MFA delete to Enabled on the bucket that keeps the only copy.
- **Verify:** Deleting a version asks for a second factor.
- **False positives:** A bucket whose versions are not the only copy of the data.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/308.html

### VS-IAC-016: Workload uses the default service account

A workload uses the default compute service account, which is shared and often over-privileged.

- **Fix:** Create a service account for this workload and grant it only the roles it needs.
- **Verify:** The workload identity is a dedicated service account.
- **False positives:** A name that happens to contain the same suffix and is not the default account.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-IAC-017: Cloudflare firewall allows every address

A Cloudflare rule allows traffic from every address.

- **Fix:** List the addresses that need access, or use a block rule for the rest.
- **Verify:** A request from an unlisted address is refused.
- **False positives:** A public site that is meant to answer every address, with no admin path behind the rule.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-IAC-018: Warehouse grants access to every account

A BigQuery or Snowflake grant names every authenticated user, or every user.

- **Fix:** Grant the dataset or warehouse to a named group.
- **Verify:** An account outside the group cannot read the data.
- **False positives:** A dataset that is published on purpose and holds no private rows.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/284.html

### VS-CODE-013: Request data reaches a shell or SQL call (Go, Java, Kotlin, PHP, Ruby, C#)

A request value is placed into a command, evaluated code or SQL text on the same line, which allows command or SQL injection.

- **Fix:** Pass arguments as a list and use parameterised queries. Never build commands or SQL from request text.
- **Verify:** Send shell and quote characters and confirm they have no effect.
- **False positives:** Values validated or escaped before this line.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/78.html
- **Reference:** https://cwe.mitre.org/data/definitions/89.html

### VS-CODE-001: Dynamic code execution (eval / new Function / exec)

Strings are compiled and executed as code. If any part is attacker-influenced this is remote code execution. Confidence is raised when the argument name traces to a request-like assignment in this project, including through a relative import. Object fields, dynamic imports, and function calls are not tracked.

- **Fix:** Replace with a data-driven approach (lookup table, JSON.parse, ast.literal_eval). Never pass user input to an evaluator.
- **Verify:** The call is removed or its argument is proven constant; add a test with a malicious input.
- **False positives:** Constant strings, build tooling, or sandboxed evaluators. Trace the argument to confirm.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/95.html

### VS-CODE-002: Shell command built from a dynamic string

A shell is invoked with an interpolated or concatenated command string (or Python `shell=True`). Untrusted input can inject extra commands.

- **Fix:** Use an argument array without a shell: `execFile(cmd, [args])` in Node, `subprocess.run([cmd, *args])` in Python. Validate inputs against an allowlist.
- **Verify:** Command uses an argument array; a test confirms metacharacters are not interpreted.
- **False positives:** Fully constant commands. Interpolated values that are validated constants.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/78.html

### VS-CODE-003: Insecure deserialization (pickle / unsafe YAML)

`pickle.load(s)` and `yaml.load` without a safe loader can instantiate arbitrary objects and execute code when fed untrusted data.

- **Fix:** Use `json`, `yaml.safe_load`, or a schema-validated format. Never unpickle data from untrusted sources.
- **Verify:** Replaced with a safe loader; tests cover malformed input.
- **False positives:** Data that is produced and consumed only by trusted, integrity-protected code paths.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/502.html

### VS-CODE-004: SQL query built with string concatenation or interpolation

A SQL statement is assembled from variables instead of bound parameters, which can allow SQL injection when any value is user-controlled.

- **Fix:** Use parameterised queries or a query builder that binds values (`?`, `$1`, `%s` placeholders passed separately).
- **Verify:** Query text is a constant; values passed as parameters; test with a quote-containing input.
- **False positives:** Interpolated identifiers that come from a fixed allowlist, or constants.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/89.html

### VS-CODE-005: TLS certificate verification disabled

Certificate validation is turned off, so any network attacker can impersonate the remote server.

- **Fix:** Remove the override and trust the proper CA bundle (`NODE_EXTRA_CA_CERTS`, `verify=<ca-path>`).
- **Verify:** Option removed; request to a bad-cert host now fails.
- **False positives:** Local development against a self-signed server; it must never ship to production.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/295.html

### VS-CODE-006: Weak hash algorithm (MD5 / SHA-1)

MD5 and SHA-1 are broken for collision resistance and unsuitable for passwords or signatures. Use here is only a problem for security purposes.

- **Fix:** Use SHA-256+ for integrity, and Argon2id, scrypt or bcrypt for passwords.
- **Verify:** Algorithm replaced for security-relevant uses; confirm context.
- **False positives:** Non-security uses such as cache keys or legacy protocol checksums.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/327.html

### VS-CODE-007: Raw HTML sink (innerHTML / dangerouslySetInnerHTML)

Assigning strings to HTML sinks can cause cross-site scripting if the content includes untrusted data.

- **Fix:** Use `textContent` or the framework's escaped bindings. If HTML is required, sanitise with a vetted library.
- **Verify:** Sink removed or input proven sanitised; test with a `<script>` payload.
- **False positives:** Constant markup or content already sanitised.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/79.html

### VS-CODE-008: Request data used as a database query (NoSQL injection)

A request object is passed straight into a query, or text is built into a `$where` clause. An attacker can send operators such as `$ne` or script and change what the query matches.

- **Fix:** Pick the expected fields, check their type, and avoid `$where`.
- **Verify:** Send an object where a string is expected and confirm it is rejected.
- **False positives:** Input already validated against a schema before this line.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/943.html

### VS-CODE-009: Request data used as a file path (path traversal)

A file is opened, sent or deleted using a request value, so `../` sequences can reach files outside the intended folder.

- **Fix:** Resolve the path and require it to stay inside an allowed folder, or map an id to a known file name.
- **Verify:** Request `../` and an absolute path and confirm both are refused.
- **False positives:** Values already reduced to a base name or checked against an allow list.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/22.html

### VS-CODE-010: Request data used as an outbound URL (SSRF)

The server fetches a URL taken from the request, which can reach internal services and cloud metadata endpoints.

- **Fix:** Allow only known hosts, resolve and block private address ranges, and do not follow redirects to them.
- **Verify:** Request a loopback or link-local address and confirm it is refused.
- **False positives:** A value checked against an allow list before this line.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/918.html

### VS-CODE-011: Redirect target taken from the request (open redirect)

The redirect destination comes from the request, so a link to this site can send people to an attacker's site.

- **Fix:** Redirect to relative paths or to an allow list of destinations.
- **Verify:** Request an external destination and confirm it is refused.
- **False positives:** A value validated as a local path before this line.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/601.html

### VS-CODE-012: Session cookie protection switched off

`httpOnly`, `secure` or `sameSite` is disabled, or `res.cookie` leaves out `httpOnly` or `secure`, which exposes the cookie to scripts, unencrypted connections or cross-site requests.

- **Fix:** Set `httpOnly` and `secure` to true and choose a `sameSite` value.
- **Verify:** The Set-Cookie response header carries HttpOnly and Secure.
- **False positives:** Cookies that scripts must read, or settings used only for local development.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/1004.html
- **Reference:** https://cwe.mitre.org/data/definitions/614.html

### VS-CODE-020: Request data merged into an object (prototype pollution)

A deep merge or path assignment with request data can change `Object.prototype`, which affects the whole program.

- **Fix:** Copy only expected fields, validate against a schema, and reject `__proto__`, `constructor` and `prototype` keys.
- **Verify:** A request containing `__proto__` leaves new objects unchanged.
- **False positives:** Libraries and versions that already block those keys, or input validated before this line.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/1321.html

### VS-CODE-014: Predictable random number used for a secret

`Math.random` is predictable, so a token, password or nonce made from it can be guessed.

- **Fix:** Use `crypto.randomBytes`, `crypto.randomUUID` or `crypto.getRandomValues`.
- **Verify:** The value comes from a cryptographic random source.
- **False positives:** A variable with such a name that is not security sensitive.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/338.html

### VS-CODE-015: JWT signature is not checked

A token is accepted with the `none` algorithm or with signature verification switched off, so anyone can forge it.

- **Fix:** Verify the signature and list only the algorithms you issue.
- **Verify:** A token with a changed payload is rejected.
- **False positives:** Code that only reads claims after another layer verified the token.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/347.html

### VS-CODE-016: Debug mode or any-host setting enabled

A debug server shows source and can run code, and `ALLOWED_HOSTS = ['*']` accepts any host header.

- **Fix:** Read debug flags from the environment with a safe default, and list the real host names.
- **Verify:** The production configuration has debug off and named hosts.
- **False positives:** Settings files used only for local development.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/489.html

### VS-CODE-017: Untrusted object deserialization (PHP, Java, Kotlin, Ruby)

Deserialising data an attacker controls can create arbitrary objects and often runs code.

- **Fix:** Use a data format such as JSON, or an allow list of classes.
- **Verify:** Untrusted input can no longer reach the deserialiser.
- **False positives:** Data that the program itself wrote and that no one else can change.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/502.html

### VS-CODE-018: XML parser resolves external entities

External entities let a crafted document read files or reach internal services.

- **Fix:** Disable document type declarations and external entities.
- **Verify:** A document with an external entity is rejected.
- **False positives:** Documents that come only from the program itself.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/611.html

### VS-CODE-019: Shell command built from a variable (Go, Ruby)

A command string with variable content is interpreted by a shell.

- **Fix:** Run the program directly and pass each argument separately.
- **Verify:** No shell interprets variable text.
- **False positives:** Variables that hold only fixed values chosen by the program.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/78.html

### VS-AGENT-004: Hidden Unicode characters in code or agent instructions

Invisible or direction-changing characters make a file read differently to a person than to a compiler or AI assistant (Trojan Source, rules-file backdoor).

- **Fix:** Delete the characters, then read the line again. Treat hidden text in an instruction file as hostile until its author explains it.
- **Verify:** Re-run `vigilsutra audit`; an editor that shows invisible characters displays none on the line.
- **False positives:** Right-to-left text that needs direction controls in a string, and test data about Unicode.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/1007.html

### VS-AGENT-001: Instruction file tries to override agent safety or scope

An agent instruction file contains phrases typical of prompt injection (ignore previous instructions, disable safety, exfiltrate). Repositories are untrusted input to any AI agent that reads them.

- **Fix:** Review the file. Remove instructions that widen tool permissions or bypass user approval. Keep agent instructions to project conventions only.
- **Verify:** A human reviewer confirms the wording is benign or removes it.
- **False positives:** Security documentation that quotes such phrases as examples, including this scanner's own docs.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/1427.html

### VS-AGENT-002: Agent configuration disables permission prompts

A committed agent configuration or script bypasses human approval for tool use (for example, a skip-permissions flag), which lets injected instructions run commands unattended.

- **Fix:** Remove the bypass from shared config. Use an explicit allowlist of safe commands and keep approval for writes and network access.
- **Verify:** Setting removed; agent prompts for privileged actions again.
- **False positives:** Throw-away sandboxes with no credentials and no network.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/250.html

### VS-AGENT-003: MCP server launched via unpinned remote package

An MCP server entry runs `npx -y` or `uvx` without a pinned version, so each launch executes whatever the registry currently serves with the agent's privileges.

- **Fix:** Pin an exact version (`pkg@1.2.3`), review the package, and run servers with least privilege.
- **Verify:** Command pins an exact version or points to a reviewed local path.
- **False positives:** Local, vetted packages already pinned through a lockfile.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-AGENT-005: Editor or agent configuration runs a command when the project is opened

A VS Code task set to run on folder open, a Claude Code session-start hook, or a git hook script under .git/hooks. Worms have planted these so they start again when a developer opens the project or runs git.

- **Fix:** Read the command and the file it runs, and check who added it. Remove the entry if the team did not write it, then treat secrets on machines that opened the project as exposed.
- **Verify:** Entry removed or reviewed and accepted in a baseline.
- **False positives:** A task or hook the team wrote on purpose, such as starting a file watcher.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-PRIV-001: Possible personal data or credential written to logs

A logging call references a variable named like a password, token, SSN, email or card number. Logs are commonly retained, shipped to third parties and broadly readable.

- **Fix:** Log stable identifiers instead of values, mask sensitive fields, and add a redaction layer to the logger.
- **Verify:** Logged payload no longer contains the field; a test asserts redaction.
- **False positives:** Log messages that only mention the word (for example 'password reset sent').
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/532.html

### VS-PRIV-002: Third-party analytics or tracking SDK referenced

A known analytics or advertising tracker is referenced. This is a privacy review prompt, not a defect: it may need consent handling and disclosure.

- **Fix:** Confirm purpose, lawful basis and consent flow with your privacy owner; disclose the vendor; configure IP anonymisation and retention where offered.
- **Verify:** Data-flow inventory lists the vendor, data sent and retention.
- **False positives:** Self-hosted analytics with no third-party transfer.
- **Maturity:** stable

### VS-PROC-001: No security policy file found

No SECURITY.md was found, so reporters have no documented way to disclose vulnerabilities privately.

- **Fix:** Add SECURITY.md with a private contact or GitHub private vulnerability reporting link and a response expectation.
- **Verify:** SECURITY.md exists at the repository root, `.github/` or `docs/`.
- **False positives:** Policy kept in an org-level `.github` repository.
- **Maturity:** stable

### VS-SUPPLY-001: Dependency fetched over an unauthenticated URL

A package manifest downloads a dependency with http:// or git://. Those URLs can be changed in transit. No advisory database is consulted.

- **Fix:** Pin a trusted version from the official registry over HTTPS. Review install scripts before they run.
- **Verify:** Re-run `vigilsutra audit` after the manifest change.
- **False positives:** An internal registry that is only reachable over plain HTTP on a network you trust. Prefer HTTPS anyway.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-SUPPLY-002: Dependency version is a wildcard

A package.json dependency is `*`, `latest`, or empty, so a later install can resolve to a different version. This is not a vulnerability match.

- **Fix:** Pin a trusted version from the official registry over HTTPS. Review install scripts before they run.
- **Verify:** Re-run `vigilsutra audit` after the manifest change.
- **False positives:** A private tool that regenerates the lockfile in the same change. The lockfile, when present, is what the install actually uses.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-SUPPLY-003: Install script downloads code

A package.json lifecycle script (preinstall, install, or postinstall) downloads or pipes remote content. The script runs on install. The remote body was not fetched.

- **Fix:** Pin a trusted version from the official registry over HTTPS. Review install scripts before they run.
- **Verify:** Re-run `vigilsutra audit` after the manifest change.
- **False positives:** A script that downloads a checksum-pinned artifact inside a build you already review.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-SUPPLY-005: Install script uses a worm-style loader or reads credential files

A package.json lifecycle script (preinstall, install, or postinstall) bootstraps a second runtime, runs a script from an editor or agent folder, decodes base64, or names a credential file. Self-spreading packages have used these on install. The script was not run.

- **Fix:** Pin a trusted version from the official registry over HTTPS. Review install scripts before they run.
- **Verify:** Re-run `vigilsutra audit` after the manifest change.
- **False positives:** A build that installs its own pinned runtime, or a private tool that writes a registry setting on install.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/506.html

### VS-SUPPLY-007: Installed package index looks replaced

With `--installed`, a package index.js is either at least 4 MB or one long line of symbols. Attackers have replaced a small index with a large obfuscated file.

- **Fix:** Compare the file with the copy from the registry. Remove the package if they differ.
- **Verify:** Re-run `vigilsutra audit --installed` after a clean install from the registry.
- **False positives:** A package that ships a generated bundle as index.js on purpose.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/506.html

### VS-SUPPLY-008: Dependency was published inside the minimum release age

The policy sets supply.minReleaseAgeHours, and `.vigilsutra/publish-times.json` says this version was published more recently than that. The file is local. Nothing is downloaded.

- **Fix:** Wait until the release is older than the policy, or pin a version you already reviewed.
- **Verify:** The publish time in the local file is older than the policy allows. Re-run `vigilsutra audit`.
- **False positives:** A clock skew, or a publish time copied from the wrong ecosystem.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/829.html

### VS-SUPPLY-006: Installed package holds a file named by an attack campaign

With `--installed`, a package under node_modules holds a file whose name a campaign in the intel bundle lists. Only the name is compared, not the content.

- **Fix:** Open the file and the campaign reference. If it matches, remove the package and treat secrets on machines that installed it as exposed.
- **Verify:** The file is gone from node_modules after a clean install. Re-run `vigilsutra audit --installed`.
- **False positives:** An unrelated file with the same name. Common names such as setup.mjs are weak evidence on their own.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/506.html

### VS-EOL-001: Runtime, image or framework is past end of life

A version named in a manifest, Dockerfile, workflow or infrastructure file belongs to a release cycle whose security support has ended, by the end-of-life data in the intel bundle. Reported only when such a bundle is installed.

- **Fix:** Move to a supported release cycle. `vigilsutra eol` lists every item with its dates.
- **Verify:** Re-run `vigilsutra audit` after the upgrade.
- **False positives:** A vendor or distribution may sell or backport support beyond the public date.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/1104.html

### VS-EOL-002: Runtime, image or framework reaches end of life soon

Security support for the release cycle in use ends within the warning window (90 days, or `eol.warnDays` in the policy). Reported only when an intel bundle with end-of-life data is installed.

- **Fix:** Plan the upgrade before the end date. `vigilsutra eol --ics` exports the dates to a calendar.
- **Verify:** Re-run `vigilsutra audit` after the upgrade.
- **False positives:** A paid or distribution support contract may extend the date.
- **Maturity:** beta
- **Reference:** https://cwe.mitre.org/data/definitions/1104.html

### VS-EXT-001: Result imported from another tool

`vigilsutra ingest` lists a result from a SARIF or Prowler file. The title, severity and note are the other tool's; VigilSutra did not check them.

- **Fix:** Follow the advice of the tool that reported it.
- **Verify:** Run the other tool again and import its new output.
- **False positives:** Whatever the other tool reports wrongly.
- **Maturity:** beta

### VS-SUPPLY-004: Dependency version matches a recorded advisory

A resolved package version falls inside one or more ranges recorded in the advisory database shipped with VigilSutra. The database is a snapshot, not a live feed, and the scan does not call the network. Whether your code reaches the vulnerable part is not checked.

- **Fix:** Upgrade to the fixed version named in the finding, then re-run the audit. If the database has no fix, remove the package or replace it.
- **Verify:** The lockfile resolves to a version outside the recorded range. Re-run `vigilsutra audit`.
- **False positives:** An advisory withdrawn after this database was built, or a version the range comparison mis-orders because it is not numeric semver.
- **Maturity:** stable
- **Reference:** https://cwe.mitre.org/data/definitions/1395.html
