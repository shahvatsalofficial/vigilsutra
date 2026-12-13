/**
 * Copyright Vatsal Shah and VigilSutra contributors.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { Rule, ScannedFile } from "../types.js";
import { enclosingBlock, isDockerfile, isTerraform, isYaml, lineRule } from "./util.js";

const db = { version: "1.0.0", category: "iac", agent: "InfraGuard", status: "potential" } as const;

export const isCompose = (f: ScannedFile): boolean => isYaml(f) && /^(?:docker-)?compose(?:[.-].*)?\.ya?ml$/.test(f.name);
export const isDbConfig = (f: ScannedFile): boolean => isYaml(f) || isDockerfile(f) || /\.(?:env|conf|cnf|cfg|ini|properties|sh|xml)$|^\.env/.test(f.name);
export const isCloudFormation = (f: ScannedFile): boolean => (isYaml(f) || f.ext === ".json") && /AWSTemplateFormatVersion|["']?Type["']?\s*:\s*["']?AWS::/.test(f.text);
export const isArm = (f: ScannedFile): boolean => f.ext === ".json" && /schema\.management\.azure\.com\/schemas\/[^"]*deploymentTemplate\.json/i.test(f.text);
const isCloud = (f: ScannedFile): boolean => isTerraform(f) || f.ext === ".bicep" || isCloudFormation(f) || isArm(f);

const sqlComment = (line: string): boolean => /^\s*--/.test(line);
/** Ports of database, cache, search and queue servers. */
const PORTS = "1433|1521|2379|3306|5432|5672|6379|7687|8123|9042|9200|11211|26257|27017";

export const dataCloudRules: Rule[] = [
  {
    ...db,
    id: "VS-DB-003",
    title: "Database listens on every network address",
    severity: "medium",
    confidence: "medium",
    cwe: ["CWE-284", "CWE-668"],
    description: "A database, cache, search or queue server is set to listen on all interfaces, or its port is published to every address of the host.",
    remediation: "Bind to a private address, publish as `127.0.0.1:port:port`, or remove the published port.",
    falsePositives: "Servers protected by a firewall or running only inside a private container network.",
    verification: "The port is not reachable from other networks.",
    applies: (f) => isDbConfig(f) || isTerraform(f),
    check: (f) => {
      if (isTerraform(f))
        return lineRule(f, /^\s*public_network_access_enabled\s*=\s*true\b/, { filter: (_m, _l, n) => enclosingBlock(f, n).openers.some((o) => /cosmosdb|_sql_server|mssql_server|postgresql|mysql|redis/.test(o)) });
      if (/\.(?:conf|cnf|ini|cfg)$/.test(f.name))
        return lineRule(f, /^\s*(?:bind(?:-address)?[ \t=]+0\.0\.0\.0\b|listen_addresses\s*=\s*'\*'|loopback_users(?:\.guest)?\s*=\s*(?:none|false)\b)/);
      const published = isCompose(f) ? lineRule(f, new RegExp(`^\\s*-\\s*["']?(?:0\\.0\\.0\\.0:)?\\d+:(?:${PORTS})(?:/tcp)?["']?\\s*(?:#.*)?$`)) : [];
      return [
        ...published,
        ...lineRule(f, /^\s*bindIp:\s*["']?0\.0\.0\.0|^\s*bindIpAll:\s*true\b|^\s*network\.host:\s*["']?0\.0\.0\.0|<listen_host>\s*(?:::|0\.0\.0\.0)\s*<\/listen_host>|--listen-client-urls[= ]\S*0\.0\.0\.0|\bmemcached\b.*\s-l\s*0\.0\.0\.0/, { skipComments: true })
      ];
    }
  },
  {
    ...db,
    id: "VS-DB-004",
    title: "Database connection without verified TLS",
    severity: "medium",
    confidence: "medium",
    cwe: ["CWE-319", "CWE-295"],
    description: "A connection setting turns TLS off or accepts any server certificate, so traffic can be read or redirected.",
    remediation: "Require TLS and verify the server certificate, for example `sslmode=verify-full`.",
    falsePositives: "Connections that never leave the host.",
    verification: "The client connects with TLS and rejects an unknown certificate.",
    applies: (f) => isDbConfig(f) || isTerraform(f) || [".js", ".ts", ".py", ".json", ".go", ".java", ".cs", ".php", ".rb", ".config"].includes(f.ext),
    check: (f) =>
      lineRule(f, /\bsslmode=disable\b|[?&]ssl=false\b|\buseSSL=false\b|\bTrustServerCertificate\s*=\s*(?:true|yes)\b|;\s*Encrypt\s*=\s*(?:false|no)\b|^\s*(?:ssl_enforcement_enabled|require_ssl)\s*=\s*false\b|^\s*security\.protocol\s*=\s*PLAINTEXT\b/i, {
        skipComments: true,
        filter: (_m, line) => !/localhost|127\.0\.0\.1/.test(line)
      })
  },
  {
    ...db,
    id: "VS-DB-005",
    title: "Database uses a default or trivial password",
    severity: "high",
    confidence: "high",
    cwe: ["CWE-1392", "CWE-521"],
    description: "A database or queue is configured with a vendor default, a very common or an empty password.",
    remediation: "Generate a long random password, keep it in a secret store and change it on any server that used the old one.",
    falsePositives: "Throw-away databases in local development that no other host can reach. CI workflow service containers are skipped.",
    verification: "The old password is refused.",
    applies: (f) => isDbConfig(f) && !/^\.(?:github|gitlab)\/|^\.gitlab-ci\.yml$|^\.circleci\//.test(f.path),
    check: (f) => [
      ...lineRule(f, /\b(?:POSTGRES(?:QL)?_PASSWORD|(?:MYSQL|MARIADB)(?:_ROOT)?_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|(?:MSSQL_)?SA_PASSWORD|ORACLE_(?:PWD|PASSWORD)|RABBITMQ_DEFAULT_PASS|REDIS_PASSWORD|ELASTIC_PASSWORD|CLICKHOUSE_PASSWORD|SNOWFLAKE_PASSWORD)["']?\s*[:=]\s*["']?(?:postgres|mysql|mariadb|root|admin|password|passw0rd|123456|oracle|guest|changeme|mongo|redis|elastic|secret|snowflake)["']?\s*(?:#.*)?$/i, { skipComments: true }),
      ...lineRule(f, /\bNEO4J_AUTH["']?\s*[:=]\s*["']?neo4j\/(?:neo4j|password)\b|^\s*requirepass\s+(?:""|'')\s*$/, { skipComments: true }),
      ...(/<(?:clickhouse|yandex)>/.test(f.text) ? lineRule(f, /<password>\s*<\/password>/) : [])
    ]
  },
  {
    ...db,
    id: "VS-DB-006",
    title: "Data access rules allow everyone",
    severity: "high",
    confidence: "medium",
    cwe: ["CWE-284", "CWE-862"],
    description: "Firebase or Firestore rules grant access without a condition, or row level security is switched off in a migration.",
    remediation: "Require authentication and check ownership in every rule; keep row level security enabled.",
    falsePositives: "Collections or tables that hold only public data.",
    verification: "An unauthenticated request is refused.",
    applies: (f) => f.ext === ".rules" || f.ext === ".sql" || (f.ext === ".json" && /rules/i.test(f.name)),
    check: (f) => {
      if (f.ext === ".sql") return lineRule(f, /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i, { filter: (_m, line) => !sqlComment(line) });
      if (f.ext === ".json") return lineRule(f, /"\.(?:read|write)"\s*:\s*(?:true\b|"true")/);
      return lineRule(f, /\ballow\s+[\w\s,]*\b(?:read|write|create|update|delete|get|list)\b[\w\s,]*:\s*if\s+true\b/, { skipComments: true });
    }
  },
  {
    ...db,
    id: "VS-DB-007",
    title: "SQL grant of every privilege to everyone",
    severity: "high",
    confidence: "high",
    cwe: ["CWE-269", "CWE-732"],
    description: "A migration grants all privileges to `PUBLIC`, or on every database to an account that may connect from any host.",
    remediation: "Grant only the needed privileges to a named role and restrict the account's host.",
    falsePositives: "Disposable test databases.",
    verification: "The grant names a role and lists privileges.",
    applies: (f) => f.ext === ".sql",
    check: (f) => lineRule(f, /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+[^;]*?\bTO\s+PUBLIC\b|\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+\*\.\*\s+TO\s+\S+@['"`]%['"`]|\bPRAGMA\s+key\s*=\s*(?:''|"")/i, { filter: (_m, line) => !sqlComment(line) })
  },
  {
    ...db,
    id: "VS-IAC-013",
    title: "Cloudflare zone allows weak or no encryption",
    severity: "medium",
    confidence: "high",
    cwe: ["CWE-319", "CWE-326"],
    description: "A Cloudflare setting turns TLS off, leaves the connection to the origin unverified or unencrypted, or accepts TLS 1.0 or 1.1.",
    remediation: "Use `ssl = \"strict\"` and a minimum TLS version of 1.2.",
    falsePositives: "A zone that serves only a static redirect.",
    verification: "The zone shows Full (strict) and TLS 1.2 or later.",
    applies: (f) => isTerraform(f) && /\bcloudflare_zone_setting/.test(f.text),
    check: (f) =>
      lineRule(f, /^\s*ssl\s*=\s*"(?:off|flexible)"|^\s*min_tls_version\s*=\s*"1\.[01]"|^\s*value\s*=\s*"(?:off|flexible|1\.[01])"/, {
        skipComments: true,
        // A bare `value` counts only in a block that names the TLS settings.
        filter: (m, _line, n) => !m[0].trimStart().startsWith("value") || /setting_id\s*=\s*"(?:ssl|min_tls_version)"/.test(enclosingBlock(f, n).body)
      })
  },
  {
    ...db,
    id: "VS-IAC-007",
    title: "Encryption switched off",
    severity: "medium",
    confidence: "high",
    cwe: ["CWE-311"],
    description: "A cloud resource turns off encryption at rest or in transit, or allows plain HTTP to storage.",
    remediation: "Enable encryption and HTTPS only.",
    falsePositives: "Resources that hold only public data.",
    verification: "The plan shows encryption enabled.",
    applies: isCloud,
    check: (f) =>
      lineRule(f, /^\s*(?:storage_encrypted|encrypted|enable_https_traffic_only|https_traffic_only_enabled|at_rest_encryption_enabled|transit_encryption_enabled)\s*=\s*false\b|["']?(?:StorageEncrypted|Encrypted|AtRestEncryptionEnabled|TransitEncryptionEnabled|supportsHttpsTrafficOnly)["']?\s*:\s*["']?false\b/, { skipComments: true })
  },
  {
    ...db,
    id: "VS-IAC-008",
    title: "Audit logging, backup or deletion protection switched off",
    severity: "low",
    confidence: "high",
    cwe: ["CWE-778"],
    description: "A resource turns off audit logging, backups, point in time recovery or protection against deletion.",
    remediation: "Enable the setting, at least in production.",
    falsePositives: "Short-lived test environments.",
    verification: "The plan shows the protection enabled.",
    applies: isCloud,
    check: (f) =>
      lineRule(f, /^\s*(?:enable_logging|is_multi_region_trail|enable_log_file_validation|deletion_protection)\s*=\s*false\b|^\s*backup_retention_period\s*=\s*0\b|^\s*enabled\s*=\s*false\b|["']?(?:IsLogging|IsMultiRegionTrail|EnableLogFileValidation|DeletionProtection|PointInTimeRecoveryEnabled)["']?\s*:\s*["']?false\b|["']?BackupRetentionPeriod["']?\s*:\s*["']?0\b/, {
        skipComments: true,
        filter: (m, _line, n) => !/^\s*enabled\b/.test(m[0]) || /point_in_time_recovery/.test(enclosingBlock(f, n).openers.at(-1) ?? "")
      })
  },
  {
    ...db,
    id: "VS-IAC-009",
    title: "Instance metadata service version 1 allowed",
    severity: "medium",
    confidence: "high",
    cwe: ["CWE-918"],
    description: "Version 1 of the metadata service answers without a session token, so a request forgery flaw can steal the instance credentials.",
    remediation: "Require tokens (`http_tokens = \"required\"`).",
    falsePositives: "Old software that cannot use version 2.",
    verification: "A metadata request without a token is refused.",
    applies: isCloud,
    check: (f) => lineRule(f, /^\s*http_tokens\s*=\s*"optional"|["']?HttpTokens["']?\s*:\s*["']?optional\b/, { skipComments: true })
  },
  {
    ...db,
    id: "VS-IAC-010",
    title: "Long-lived access key created by infrastructure code",
    severity: "medium",
    confidence: "high",
    cwe: ["CWE-798", "CWE-522"],
    description: "The template creates a permanent access key, which is also stored in the state or stack output.",
    remediation: "Use roles, workload identity or short-lived tokens.",
    falsePositives: "A system outside the cloud that supports no other login.",
    verification: "No key resource remains.",
    applies: isCloud,
    check: (f) => lineRule(f, /^\s*resource\s+"(?:aws_iam_access_key|google_service_account_key|azuread_application_password|azuread_service_principal_password)"|["']?Type["']?\s*:\s*["']?AWS::IAM::AccessKey\b/, { skipComments: true })
  },
  {
    ...db,
    id: "VS-IAC-011",
    title: "Kubernetes API reachable from the internet",
    severity: "medium",
    confidence: "medium",
    cwe: ["CWE-284"],
    description: "A managed cluster exposes its API endpoint publicly without a list of allowed addresses, or private mode is off.",
    remediation: "Use a private endpoint or list the allowed address ranges.",
    falsePositives: "Ranges restricted elsewhere, such as in another module.",
    verification: "The endpoint refuses other addresses.",
    applies: isCloud,
    check: (f) =>
      lineRule(f, /^\s*(?:endpoint_public_access\s*=\s*true|enable_private_cluster\s*=\s*false|private_cluster_enabled\s*=\s*false)\b|["']?EndpointPublicAccess["']?\s*:\s*["']?true\b/, {
        skipComments: true,
        filter: (m, _line, n) => !/public_?access/i.test(m[0]) || !/public_access_cidrs|PublicAccessCidrs/.test(isTerraform(f) ? enclosingBlock(f, n).body : f.text)
      })
  },
  {
    ...db,
    id: "VS-IAC-012",
    title: "Cloud resource allows every web origin",
    severity: "low",
    confidence: "medium",
    cwe: ["CWE-942"],
    description: "A cross-origin rule of a bucket, API or function allows `*`.",
    remediation: "List the origins that need access.",
    falsePositives: "Public read-only assets and APIs.",
    verification: "Other origins are refused.",
    applies: (f) => isCloud(f) || /^serverless\.ya?ml$/.test(f.name),
    check: (f) =>
      lineRule(f, /["']?\b(?:allowed_origins|allow_origins|AllowedOrigins|AllowOrigins|allowedOrigins)\b["']?\s*[:=]\s*\[?\s*["']\*["']|^\s*-\s*["']\*["']\s*$/, {
        skipComments: true,
        filter: (m, _line, n) => !m[0].trimStart().startsWith("-") || /\b(?:AllowedOrigins|AllowOrigins|allowedOrigins)\b["']?\s*:\s*$/.test(f.lines[n - 2] ?? "")
      })
  },
  {
    ...db,
    id: "VS-IAC-014",
    title: "Cloud snapshot or machine image is public",
    severity: "high",
    confidence: "medium",
    cwe: ["CWE-284"],
    description: "A snapshot, machine image or AMI is marked public, so anyone can copy the disk.",
    remediation: "Keep the snapshot private. Share it only with the accounts that need it.",
    falsePositives: "A public image that is meant to be published, with no private data on the disk.",
    verification: "The snapshot or image is not listed as public.",
    applies: isCloud,
    check: (f) =>
      lineRule(f, /^\s*(?:publicly_accessible|public)\s*=\s*true\b/, {
        skipComments: true,
        filter: (_m, _line, n) => /snapshot|machine_image|\bami\b/i.test(`${enclosingBlock(f, n).openers.join(" ")} ${enclosingBlock(f, n).body}`)
      })
  },
  {
    ...db,
    id: "VS-IAC-015",
    title: "Object versioning can be deleted without a second factor",
    severity: "medium",
    confidence: "medium",
    cwe: ["CWE-308"],
    description: "Versioning is on, but MFA delete is off, so one stolen key can remove every version.",
    remediation: "Set MFA delete to Enabled on the bucket that keeps the only copy.",
    falsePositives: "A bucket whose versions are not the only copy of the data.",
    verification: "Deleting a version asks for a second factor.",
    applies: isCloud,
    check: (f) => lineRule(f, /^\s*mfa_delete\s*=\s*(?:false\b|"Disabled"|'Disabled')/, { skipComments: true })
  },
  {
    ...db,
    id: "VS-IAC-016",
    title: "Workload uses the default service account",
    severity: "medium",
    confidence: "medium",
    cwe: ["CWE-250"],
    description: "A workload uses the default compute service account, which is shared and often over-privileged.",
    remediation: "Create a service account for this workload and grant it only the roles it needs.",
    falsePositives: "A name that happens to contain the same suffix and is not the default account.",
    verification: "The workload identity is a dedicated service account.",
    applies: isCloud,
    check: (f) => lineRule(f, /-compute@developer\.gserviceaccount\.com|service_account_id\s*=\s*"default"/, { skipComments: true })
  },
  {
    ...db,
    id: "VS-IAC-017",
    title: "Cloudflare firewall allows every address",
    severity: "medium",
    confidence: "medium",
    cwe: ["CWE-284"],
    description: "A Cloudflare rule allows traffic from every address.",
    remediation: "List the addresses that need access, or use a block rule for the rest.",
    falsePositives: "A public site that is meant to answer every address, with no admin path behind the rule.",
    verification: "A request from an unlisted address is refused.",
    applies: (f) => isCloud(f) || isYaml(f) || f.ext === ".tf",
    check: (f) =>
      lineRule(f, /["'](?:0\.0\.0\.0\/0|\(ip\.src in \{0\.0\.0\.0\/0\})["']/, {
        skipComments: true,
        filter: () => /cloudflare/i.test(f.text) && /\ballow\b|\bskip\b/i.test(f.text)
      })
  },
  {
    ...db,
    id: "VS-IAC-018",
    title: "Warehouse grants access to every account",
    severity: "high",
    confidence: "medium",
    cwe: ["CWE-284"],
    description: "A BigQuery or Snowflake grant names every authenticated user, or every user.",
    remediation: "Grant the dataset or warehouse to a named group.",
    falsePositives: "A dataset that is published on purpose and holds no private rows.",
    verification: "An account outside the group cannot read the data.",
    applies: isCloud,
    check: (f) =>
      lineRule(f, /allAuthenticatedUsers|special_group\s*=\s*["']allUsers["']/, {
        skipComments: true,
        filter: () => /bigquery|snowflake/i.test(f.text)
      })
  }
];
