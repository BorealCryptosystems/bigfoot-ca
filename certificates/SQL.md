# SQL storage behavior

Bigfoot CA supports PostgreSQL and MySQL through its `nosql` storage
interface. A successful build does not establish qualification of a particular
multi-instance deployment or of an experimental issuance workflow.

For MySQL `db.dataSource`, Bigfoot CA rejects `clientFoundRows=true` because
conditional writes rely on affected-row counts. Remove that option from an
existing configuration; the driver default is `false`.

At startup, Bigfoot CA verifies that SQL tables used for conditional writes
have compatible primary keys and column types. MySQL requires InnoDB. The
original `VARBINARY(255)` key and `BLOB` value are valid; larger `VARBINARY`
keys and `MEDIUMBLOB` or `LONGBLOB` values are accepted. The columns must be
named `nkey` and `nvalue`, in that order, with no extra columns. `nkey` must
be non-null and `nvalue` must remain nullable. An incompatible schema is
refused. Back up and repair the database offline before restarting; the
driver does not migrate table contents automatically.

`db.maxOpenConns` optionally limits connections in each CA database pool. It
must be positive when set. Zero or omission retains the unlimited inherited
`database/sql` default. Budget connections across all CA replicas, configured
stores and other clients. This setting is per pool, not a cluster quota, and
does not itself qualify multiple active instances. Non-SQL backends reject a
positive value. The bounded SQL deployment profile requires a positive value.

`db.sqlOperationTimeout` is an optional positive Go duration. Omission
defaults to 15 seconds. It bounds a pool wait and the complete SQL operation
including transaction retries. The inherited `nosql.DB` interface has no
request context, so an operation can complete after HTTP client disconnect.
A timeout is an error, not proof of rollback after an uncertain commit.
Non-SQL backends reject this setting.

SQL transactions consume ACME nonces with a row lock. PostgreSQL retries a
complete transaction after a confirmed SQLSTATE `40001` abort, at most 16
times with bounded delay. `40001` is not converted directly to `badNonce`:
after retry, an absent nonce produces `badNonce` with a fresh response nonce.
Exhausted retries produce a structured ACME `serverInternal` error. A failed
nonce creation produces `serverInternal` without a `Replay-Nonce` header; the
client must obtain another nonce. A failed commit with uncertain durable
outcome is not retried automatically; inspect stored state before retrying.
