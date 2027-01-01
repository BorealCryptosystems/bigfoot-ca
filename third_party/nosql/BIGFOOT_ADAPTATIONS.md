<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# NoSQL integration

This directory contains the upstream module identified in `go.mod`. The consuming modules select its `v0.8.0` release and `go.work` replaces that version with this local copy. The original Apache-2.0 license and module path are retained. The upstream module checksum is `h1:FBTCUfKPmWYbrozW+RBKu+fnvbn+zr5rVli/XB4Jp4A=`.
[`PROVENANCE.tsv`](PROVENANCE.tsv) records upstream revision
`94ac97cb831706d7277a98e398a0d9115d040eb4` and the hashes of all 249 Go files.
8 files match the published module, 8 are adapted and 233 are local additions.
Added files have no upstream hash. The global Apache-2.0 licence matches the
published module; local files retain their own notices where present.
The automated manifest check verifies local integrity, not SQL semantics.

The bbolt adapter exposes `UpdateWithClock` for transactions that explicitly
trust the local writer clock. It checks time predicates inside the exclusive
write transaction. Ordinary `Update` still rejects those predicates.
For operation reservations, `AssertServerTimeWindow` checks both signed
bounds against one store time after lock acquisition. SQL also bounds clock
drift against fresh local readings bracketing the database query. A retry
obtains a fresh sample inside its own transaction.

The SQL adapters support an offline transition to exclusive administration.
The transition checks the active authority identity and the ACME coordination
record before updating the role. See [exclusive SQL administration](../../certificates/SCOPED_POLICIES.md#exclusive-sql-administration) for prerequisites and restart behavior.

This local copy requires Go 1.27.5 and resolves `github.com/jackc/pgx/v5`
at v5.13.0, `golang.org/x/net` at v0.64.0, and
`github.com/klauspost/compress` at v1.20.2 when built on its own. pgx
reloads file-backed PostgreSQL client certificates for new TLS handshakes;
deployments using `sslcert` and `sslkey` must keep those files readable for
the lifetime of the database connection pool. The PostgreSQL adapter keeps
the parsed configuration through `pgx.ConnConfig.Copy` when it creates a
database and does not override its TLS client certificate settings.

The upstream Smallstep triage workflow is omitted from this copy. It used
`pull_request_target` and an organization project token unrelated to Bigfoot
CA. Only workflows in the repository's root `.github/workflows` directory
are used for Bigfoot CA CI.

Bigfoot CA changes the PostgreSQL and MySQL drivers and adds scoped storage operations used by the CA. The behavior relevant to SQL deployment includes:

- An insertion through `CmpAndSwap` on a missing key is conditional when the new value is nonempty. The two SQL drivers reject a pre-existing table without the required primary key. Both drivers preserve the inherited equality of absent and empty old values for an already visible row. On MySQL, a concurrent insertion of an empty value can also be followed by another successful comparison against that value; PostgreSQL's conditional insert reports the competing insertion as a lost swap. Callers that reserve an index must use a nonempty stored value.
- When pgx reports a closed connection while opening a read-only transaction, PostgreSQL `View` can make one more attempt to begin the read within the original deadline. This occurs before the callback. The callback, writes and commit are never replayed.
- SQL keys longer than 255 bytes are rejected before a conditional insertion.
- Direct PostgreSQL and MySQL `CreateTable` calls verify the required columns and primary key before returning success, including after a PostgreSQL catalog conflict. MySQL also requires InnoDB for transaction rollback. Compatible MySQL tables may widen `nkey` to `VARBINARY(255)` or greater and `nvalue` to `BLOB`, `MEDIUMBLOB` or `LONGBLOB`. Table creation through the inherited `Update(Tx)` command does not perform this verification; Bigfoot CA creates tables separately at startup.
- MySQL conditionally inserts with an exclusive duplicate-key lock and compares the affected-row count before reporting success. The driver refuses `clientFoundRows=true`, which makes that count ambiguous. Remove this option from an existing MySQL DSN; the driver default is `false`.
- A MySQL deadlock is returned as an error after rollback; Bigfoot CA does not retry the transaction inside the driver. The caller must reconcile an uncertain or failed operation according to its own contract.
- The temporary MySQL connection used to ensure the database exists is closed before the operational pool is opened.
- MySQL first connects to the configured database. It attempts database creation only when MySQL reports that the database is absent, so an application account for a provisioned database does not need database-creation privilege.
- PostgreSQL and MySQL expose a per-pool connection limit to the Bigfoot CA database configuration. The default remains the inherited unlimited Go `database/sql` pool behavior; the bounded SQL deployment profile requires a positive `db.maxOpenConns` value.
- SQL operations have a configurable internal deadline (`db.sqlOperationTimeout`, 15 seconds by default). It covers connection waits, direct queries and all statements in a transaction, including retries. The inherited `nosql.DB` interface has no request context, so an HTTP client disconnect does not cancel an operation immediately. A timeout of an autocommit write may leave its durable outcome uncertain; `Set` and `Del` report that uncertainty. A `COMMIT` error without an explicit PostgreSQL `40001` response is not retried.
- A failed `Update` operation rolls back its SQL transaction before returning, including unsupported commands. MySQL DDL causes an implicit commit, so a transaction mixing table creation/deletion with data writes is not atomic; Bigfoot CA creates tables separately at startup.
- A `Get` within SQL `Update(Tx)` locks the selected row until transaction completion. This makes the ACME nonce read-then-delete sequence single-use across concurrent SQL connections. PostgreSQL `Update` and `CmpAndSwap` retry the complete transaction after an explicit SQLSTATE `40001` abort, at most 16 attempts within the operation deadline. A nonce found consumed on retry is reported as ACME `badNonce`; an exhausted retry is a structured `serverInternal` error. Other PostgreSQL errors and uncertain commits are not retried. This changes only the PostgreSQL and MySQL drivers, not the local stores.
- If ACME nonce creation fails, the response is a structured `serverInternal` problem without a `Replay-Nonce` header: no new nonce was stored. The client must obtain another nonce before retrying.
- An `Update(Tx)` commit error is returned as an uncertain outcome without a misleading rollback attempt after `Commit`. The caller must reconcile the durable state before repeating a business operation.
- MySQL database and table identifiers are quoted with escaped backticks before entering SQL text. Values continue to use bound parameters.

The public `nosql.DB` interface is unchanged. Bigfoot adds `CmpOrRollback` to the inherited bbolt and Badger v1/v2 `Update(Tx)` implementations. Each comparison reads in the backend's native write transaction. A missing key matches a nil expected value; a present key, including one with an empty value, does not. A mismatched comparison returns `database.ErrCompareFailed` and rolls back all earlier writes in that transaction. Ordinary context-aware data transactions require existing tables and reject schema commands. Explicit local initialization uses `InitializeContext`: one table creation followed by comparisons and writes in the same transaction. Shared service handles do not provide this capability. bbolt and Badger v1/v2 table commands in `Update(Tx)` also participate in the batch transaction; a failed later comparison rolls back both schema and data. A Badger table deletion too large for one transaction returns the engine limit error atomically instead of deleting independent batches. The existing `CmpAndSwap` behavior is unchanged. Local tests exercise matching, missing and empty values, rollback after a prior write, and concurrent insertion on all three drivers.

A failed or uncertain SQL commit remains an error. This patch does not make a sequence of separate ACME operations atomic across CA instances; callers must enforce their own transaction invariants.

The upstream `v0.8.0` release and checksum identify the imported baseline. Keep the upstream copyright and license notices in their original files when updating the copy. Report vulnerabilities affecting this included code through the [Bigfoot CA security policy](../../SECURITY.md).

Badger v1 and v2 Update distinguish an optimistic snapshot conflict from an
uncertain storage failure. ErrTransactionConflict is returned only when the
native provider rejected the transaction before dispatching writes; the native
error remains in the error chain. This is not an automatic retry policy or
permission to repeat a signing operation. Other storage failures remain unchanged.


Locked comparison reads for both MTC trust formats enforce fixed field bounds before allocating the returned SQL value. Unknown trust keys are errors, never unbounded reads. Absent-row reservations and compare-and-swap inserts enforce the same key and value bounds. These are storage-format bounds; the application also validates its policy-specific limits.

MySQL transport capacity includes two copies of a value and 4096 bytes of bounded key, identifier, statement and protocol framing. Runtime and offline initialization check the same bound against client, current-session and global packet ceilings. ACME callers of the existing capacity interface inherit this requirement.

PostgreSQL value-capacity validation never creates a table when `migrate=false`, including on an administrative handle. Only explicit preparation may execute DDL; validation-only handles refuse migration.

Badger v1/v2 support existing-only and read-only table-store opens through FileOptions. Existing directory, manifest and value logs are required before native open; native transaction recovery is allowed, truncation is disabled. Native locks fail immediately within the configured lock timeout. Custom OpenFile hooks remain unsupported and are rejected before opening. Separate existing value directories are supported. Identity and role checks remain the caller's responsibility after open and before use.

ContextClockedUpdater explicitly combines native clock predicates and cancellation. Local bbolt and Badger transactions use their writer clock after preceding comparisons; shared adapters retain their server-clock queries after locked comparisons. Optimistic Badger transactions require a write to validate their read set at commit, even for unchanged logical values. Existing non-clocked local ContextUpdater still rejects time predicates. No retry or alternate clock is introduced.
