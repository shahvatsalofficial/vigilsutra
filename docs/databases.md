# Database checks by engine

VigilSutra reads configuration, compose files, manifests, templates and migrations. It does not connect to a database, and it does not match engine versions against advisories or end-of-life dates.

| Engine | Open to all (003) | Auth off (001, 002) | Default password (005) | Other |
| --- | --- | --- | --- | --- |
| PostgreSQL | yes | yes | yes | TLS off (004), grants (007), row security off (006) |
| MySQL, MariaDB | yes | yes | yes | TLS off (004), grants (007) |
| SQL Server | published port | no | yes | TLS off (004) |
| Oracle | published port | no | yes | |
| CockroachDB | published port | yes | no | |
| MongoDB | yes | yes | yes | |
| Redis, Valkey | yes | yes | yes | |
| Memcached | yes | no | no | |
| Elasticsearch, OpenSearch | yes | yes | yes | |
| Cassandra | published port | yes | no | |
| Neo4j | published port | yes | yes | |
| ClickHouse | yes | no | yes | |
| DynamoDB | no | no | no | Recovery off (VS-IAC-008) |
| Cosmos DB | public network (Terraform) | no | no | |
| Firestore, Realtime Database, Supabase | no | no | no | Open access rules (006) |
| Snowflake, BigQuery | open ranges (VS-IAC-001) | no | Snowflake default password (005) | Public principals (VS-IAC-018) |
| Kafka | published port | yes | no | Plaintext client (004) |
| RabbitMQ | yes | no | yes | |
| etcd | yes | yes | no | |
| SQLite | not applicable | not applicable | not applicable | Empty `PRAGMA key` (007). No network server |

Credentials inside connection URLs are reported by `VS-SECRET-013` for any engine. Public cloud databases and unencrypted storage are `VS-IAC-004` and `VS-IAC-007`.
