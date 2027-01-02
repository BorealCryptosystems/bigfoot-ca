# SQL storage behavior

Bigfoot CA supports PostgreSQL and MySQL through its `nosql` storage
interface. A successful build does not establish qualification of a particular
multi-instance deployment or of an experimental issuance workflow.

The supported multi-instance X.509 topology follows the step-ca model:
instances serve the same CA with one identically configured issuing intermediate,
share PostgreSQL or MySQL through `nosql`, and use synchronized configuration.
The operator distributes configuration changes and reloads or restarts every
instance; sharing the database does not synchronize `ca.json` or signing keys.
This topology uses the fixed-issuer configuration without a multi-issuer plan.
An issuer-plan registry and its guard are local resources, not shared SQL state.
Do not deploy concurrent replicas of an issuer-plan authority using separate
local registries and assume that their serials, key blocks or CRL state are
coordinated. Configuring SQL for other CA data does not change that boundary.
Embedded databases remain single-process stores. Experimental MTC has a separate
deployment contract and is not part of this X.509 topology.

For the upstream deployment model and its ACME concurrency limitations, see
[step-ca high availability](https://smallstep.com/docs/step-ca/certificate-authority-server-production/#high-availability).

For MySQL `db.dataSource`, Bigfoot CA rejects `clientFoundRows=true` because
conditional writes rely on affected-row counts. Remove that option from an
existing configuration; the driver default is `false`.

At startup, Bigfoot CA verifies that SQL tables used for conditional writes
have compatible primary keys and column types. PostgreSQL requires permanent
tables; `UNLOGGED` and temporary tables are refused. MySQL requires InnoDB. The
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

## New SQL authority

Provision the PostgreSQL database and schema or MySQL database before running
`bigfoot-sql-init`. Use a separate initialization principal with schema creation
rights; keep its credentials in an absolute, regular, owner-only JSON file
containing `type`, `dataSource`, `database` and optional `maxOpenConns` and
`sqlOperationTimeout`. The CA configuration must meet the same file rule.
Neither path may contain a symlink or Windows reparse point. On Linux each
opened file must belong to the effective user and grant no group or other
permissions. On Windows its owner must be the current user and its DACL may
grant access only to that user, LocalSystem and Administrators. Relative CLI
file arguments are resolved against the process working directory before these
checks. Relative references inside `ca.json` keep the configuration file as
their base. The CA configuration retains the less privileged runtime
principal. The two files must name the same SQL type and database. Do not put
passwords in arguments.
The tool limits the initialization file to 1 MiB and refuses duplicate or
unknown fields. In the CA configuration, `authority.authorityId` is a required
canonical, nonzero UUID for both classic and MTC authorities, including PQC.
An MTC authority retains its protocol CA ID in a separate field; neither
identifier is regenerated when opening an existing store.

First inspect the target without DDL:

```text
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> --inspect-target
```

The output is a SHA-256 digest of the target identity observed by this
initializer session, not a durable CA or store identity and not a secret.
Repeat this preflight after a database server restart. Inspect the intended target separately
using SQL administration tools. Then exclude the runtime SQL principal and its
active sessions, and initialize with the inspected digest:

```text
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> \
  --init-principal <sql-account> --service-principal <runtime-sql-account> \
  --expected-target-sha256 <64-hex-characters> --offline-confirmed
```

The command verifies the target digest and technical exclusion before DDL,
then refuses any occupied schema. PostgreSQL holds an initialization session
and transaction through table creation and publication. MySQL holds one
session and a durable pending marker because DDL commits implicitly. Both
drivers require the exact expected table inventory, value capacity and an
empty schema before publishing role v3, ACME order v3, EAB index and applicable
MTC continuity markers. Classical SQL initialization publishes the initial
ACME finalizer barrier in this same transaction and verifies it before the
runtime account can start. Never manufacture a missing barrier at startup
or reset an existing owner generation. A database initialized without this
row must remain offline pending inspection of its existing owners and work.
See [RA operations](../docs/RA_OPERATIONS.md) for the separate, explicit
upgrade of a stopped, initialized classical authority. For the MTC role, it also creates the
`bigfoot_mtc_journal_v1` table with a CAS-protected genesis state and an
empty published head bound to the configured log origin, plus the separate
`bigfoot_mtc_acme_order_v1` table for bounded order locators and their
transactional count. The genesis transaction also records landmark zero and
the latest-landmark cursor. It verifies the state row after publication. MySQL
must provide `MEDIUMBLOB` capacity for the journal table. The pending marker row is
removed in the final transaction; its table remains empty. An interruption
or uncertain COMMIT is
not a success. A partially initialized MySQL schema requires explicit offline
inspection and recreation; rerunning the command against it is refused.
Bigfoot CA 0.4.0 requires a fresh SQL store. It does not migrate a previous
release's role or repair it automatically. The configured `acmeOrderLimits`
policy is persisted with the role.

For an MTC SQL authority, inspect all configured SQL targets before DDL.
Prepare the independent `mtc.viewStore` before initializing the authority.
Inspect it with `--store view --inspect-target`; initialize
it with `--store view`, its own `--expected-target-sha256`, the separately
inspected `--authority-target-sha256`, and the ordinary principal and offline
confirmation arguments. If `mtc.lifecycle` is configured, also provide
`--lifecycle-state-target-sha256` and
`--lifecycle-anchor-target-sha256`. The initializer requires distinct target
digests, an empty schema, runtime principal exclusion, the
`bigfoot_mtc_ca_view_v1` table, the separate
`bigfoot_mtc_domain_id_v1` table and the exact empty view head. Runtime compares
the live physical targets again and refuses overlap. Prepare and restore
this view separately from the authority database. The final publication
transaction writes a random 256-bit `domain-id-v1` in the dedicated identity
table alongside the view genesis. The initialization marker table remains empty.
Read it with `--store view --inspect-domain-id` using the view's initialization
DB configuration. This read does not change the store.

For an MTC authority with `mtc.lifecycle`, prepare the two configured trust
databases separately before starting the CA. Use the same procedure and
principal separation with `--store lifecycle-state` and then
`--store lifecycle-anchor`; each invocation needs its own initialization DB
configuration and target digest. The target's SQL driver and logical database
must match the corresponding `stateStore` or `anchorStore` in `ca.json`.
The initializer creates `bigfoot_mtc_trust_v1`, `bigfoot_mtc_domain_id_v1`
and the initialization marker table in each trust database. Its final
transaction removes the pending marker and writes a random 256-bit
`domain-id-v1` in the dedicated identity table. Read each ID with
`--store lifecycle-state --inspect-domain-id` or
`--store lifecycle-anchor --inspect-domain-id`, using the corresponding
initialization DB configuration. It does not write the lifecycle identity
or policy; the CA binds those values on first startup. Back up and restore
the two trust databases independently. An interrupted initialization requires
offline inspection before recreation or retry. At startup, the CA requires
the domain ID in both stores and refuses a missing, extra or pending marker
row.

Initialize the MTC authority last. Add `--view-domain-id <64-hex-characters>`
to its initialization command. When `mtc.lifecycle` is configured, also add
`--lifecycle-state-domain-id` and `--lifecycle-anchor-domain-id` with their
inspected values. The authority role records these IDs durably. At startup,
the CA preflights all three configured domains before runtime reconciliation,
then compares the role with the actual opened view, state and anchor stores
before using their state. A restored database with a different domain ID is
refused even if its SQL target name is unchanged. A PostgreSQL server restart
does not change these IDs. They are public identity labels, not MACs and not
protection against an administrator able to rewrite both the role and stores.
When granting the runtime principal access after offline initialization,
grant `SELECT` on `bigfoot_authority_init_v1` in the view and lifecycle
databases so it can verify their domain IDs. The runtime does not need
`INSERT`, `UPDATE` or `DELETE` on that table. Keep DDL permissions reserved
for the separate initialization principal.

With an active order v3 schema, account deactivation takes effect when the
account status is stored. The periodic order worker then examines bounded
pages of the compact index and invalidates non-PoP orders still `pending` or
`ready`. It compares the deactivated account and exact order state in the same
transaction; an order with a signing intent remains in reconciliation. PoP
account deactivation stores the account status first; PoP slots are then
reclaimed by the bounded periodic sweep or startup reconciliation. A corrupt
PoP slot closes PoP admission and requires offline repair but does not restore
account access. The delay before
an open order is marked invalid depends on the number of indexed orders and
the configured cleanup interval; no completion time is guaranteed. This
worker is enabled in the source for an active v3 authority; its behavior on
real SQL engines remains unqualified.

The SQL runtime checks that the durable v3 role matches its configured CA
identity, that the pending marker table is empty and that the ACME/EAB schema
markers and value capacities are present. Source integration does not qualify
PostgreSQL or MySQL execution; real database tests belong to the later
qualification sequence.

Classic ACME finalization on shared SQL reserves the order and CSR before
calling the signer. If the signer returns an error, the server records a
`signer-error-uncertain` diagnostic in the durable finalization intent and
keeps the order `processing`. A repeat finalize request refuses signing again
and reports that operator reconciliation is required. The CA may have signed
before an error was returned, including a storage error after signing or an
HSM timeout. Inspect the exact order, CSR, issuance records and certificate
state before resolving such an incident. Do not delete the intent or reset
the order solely because the client saw an error. Automatic recovery of this
uncertain outcome is not available.

Direct classical API issuance and renewal, including composite profiles,
do not use that ACME order intent. The API calls the signer before storing
the leaf and attribution; its local store now refuses a serial collision,
but no durable operation identifier lets a client retrieve the exact result
after a crash. A storage error or signer timeout is not proof of rollback.
Do not blindly repeat the request. Inspect the CA registry and signer records
before deciding whether a new issuance is appropriate. An external CAS that
cannot return the exact prior result leaves the outcome unresolved.

## Standalone administration

For provisioner and external account policies, see
[exclusive SQL administration](SCOPED_POLICIES.md#exclusive-sql-administration).
The optional `authority.exclusiveSQLAdmin` mode reserves one connection
and binds a single active administrator service to the durable classical
role. New installations can select it during initialization. Existing
compatible authorities need an explicit offline role transition using
`bigfoot-sql-init --enable-exclusive-admin`. The ordinary initialization
command continues to reject occupied schemas.

## EAB account index

The fresh SQL initializer creates an empty EAB account index and publishes
its completion marker with the authority role. A missing or invalid marker
makes the SQL service refuse startup. An existing schema with an older role
or missing marker is refused; no backfill is available.

EAB account creation binds the account, its key index, EAB key and reverse
index in one conditional storage transaction. SQL EAB administrative key
creation and deletion likewise update their indexes atomically. SQL lists
return at most 32 keys per page and refuse a provisioner index exceeding
65,535 encoded bytes. This cap fits the existing MySQL `BLOB` column;
PostgreSQL and MySQL `MEDIUMBLOB`/`LONGBLOB` deployments use the same
application cap. A new key that would exceed it is refused before mutation.
An existing larger index up to 1 MiB remains readable and can be reduced
through key deletion; new key creation is refused until it falls below the
common cap. Indexes above 1 MiB require offline repair.
Each EAB key row is limited to 65,535 encoded JSON bytes. The provisioner
index and selected rows share a 2 MiB stored-value budget; a shorter page
continues through its cursor.
These storage operations are exposed by the classical CA
administration API when EAB is
enabled on a provisioner; see [EAB administration](EAB_ADMIN.md).

Wire OIDC and DPoP token rows have separate 65,535-byte encoded JSON limits
that fit the existing MySQL `BLOB` columns. A verified token and its challenge
validation are committed together; a failed or uncertain commit does not
authorize a second blind write. Legacy oversized rows are refused without
truncation and require offline diagnosis and repair. This storage limit does
not bound the size of an external OIDC response before transformation.

## ACME renewal replacement index

An accepted `newOrder.replaces` reserves the validated public ARI certificate
identifier in `acme_order_replacements`. The order, authorizations, challenges
and reservation are written in one transaction for classic and PoP orders.
The classic storage path accepts at most 128 authorizations, eight challenges
per authorization, 4 KiB per identifier or challenge field and 1 MiB of
serialized resources in that transaction.
An active order keeps the reservation; an invalid order releases it through a
conditional transaction, including when its invalidation is first observed
while another replacement is requested. A conflicting active reservation
returns ACME `alreadyReplaced` with HTTP 409. Existing orders without
`replaces` retain their meaning and receive no inferred reservation.

The public ARI `renewalInfo` resource uses the SQL server clock when deciding
whether its certificate has expired. If that clock cannot be read, the
resource returns a server error instead of substituting a CA process clock.
Synchronize SQL servers across a database failover; one server clock cannot
guarantee monotonic time across distinct servers.

The offline SQL initializer creates the replacement table. A running SQL CA
requires it to exist and will not create it. The initializer accepts only a
new, empty authority schema.

## Offline recovery of an externally signed ACME order

`bigfoot-acme-external-reconcile` is a separate operator executable for one
classic ACME order whose external signer may already have produced a
certificate. Build it from `certificates` with
`go build ./cmd/bigfoot-acme-external-reconcile`. It accepts the existing CA
configuration, the opaque order ID (1–64 ASCII letters, digits, `_` or `-`),
and a required `--offline-confirmed` flag. It does not initialize a CA,
listener, authority, key manager or signer. The configuration may contain a
database secret; protect the file and never pass the secret as an argument.
The configuration must be an absolute regular file without symbolic-link or
reparse-point components. On Linux it must belong to the effective user and
have no group or other permissions; on Windows its owner must be the current
user and its DACL may grant access only to that user, LocalSystem and
Administrators. The command parses bytes from the checked open handle.

Stop all other CA writers using the store and take a consistent backup of
the database and issuance state before invoking this tool. The flag records
an operator assertion; the command cannot prove the shutdown of SQL peers.
A local bbolt or Badger store uses its native exclusive open lock. The
local database path must be absolute and contain no symbolic-link or
reparse-point component; its identity is checked before and after opening.
The configuration must match the durable **classic v3** role. The order schema
marker must be complete v3. Both checks precede ACME table preparation or
any recovery effect.
For SQL, the configured classic `authorityId` is compared with the durable
role. The operator must still verify that the configured database endpoint
is the intended authority; a matching role and schema marker do not prove
the network target.

```sh
bigfoot-acme-external-reconcile \
  --config /secure/ca.json \
  --order-id ORDER_ID \
  --offline-confirmed
```

The operation rechecks the exact signed result, the approved template,
order binding and proof that the result was recorded before expiry. It may
promote a previously stored raw response only when those checks succeed,
then stores the exact CA certificate and publishes `valid` idempotently.
Insufficient or ambiguous proof is refused; the tool never starts a new
signing operation. A disabled ACME account remains disabled. A failure or
interrupted result requires inspection of durable state before retrying;
the command intentionally omits underlying database errors from stdout and
stderr because drivers may include credentials. Runtime recovery on
PostgreSQL, MySQL, bbolt and Badger remains unqualified.

## Offline audit of the SLH processing-result index

`bigfoot-acme-slh-index` inventories the compact index used to resume signed
SLH orders that remain `processing`. Build it from `certificates` with
`go build ./cmd/bigfoot-acme-slh-index`. Run it only while every CA writer is
stopped, after a consistent backup of the database and issuance state. The
required `--offline-confirmed` flag records the operator's assertion; it does
not prove that other processes or signers have stopped. By default the command
only audits. `--repair` adds an index entry only when the exact durable SLH
result, claim and processing order agree. It never signs, stores a certificate
or changes an order to `valid`. A conflicting or corrupt entry is refused and
requires separate investigation.

For bbolt or Badger, use an absolute database path without symbolic-link
components. The command checks the path identity before and after opening
the existing database under its native exclusive lock. Use an absolute,
regular, owner-only CA configuration file without a symbolic link.
On Linux the configuration must belong to the effective user and have no
group or other permissions. On Windows its owner must be the current user
and its DACL may grant access only to that user, LocalSystem and
Administrators. The same rule applies to the separate SQL maintenance file.
The command parses bytes from the checked open handle, without reopening the
path.

```sh
bigfoot-acme-slh-index --config /secure/ca.json --offline-confirmed
bigfoot-acme-slh-index --config /secure/ca.json --offline-confirmed --repair
```

For PostgreSQL or MySQL, supply a separate maintenance login in an owner-only
JSON database configuration file, and list **every** login that could write
this authority, including current v3 CA logins. Disable or lock those logins,
close their sessions and drain their signers before invoking the command.
The SQL driver verifies the supplied inventory and session visibility; it
cannot prove that the inventory is exhaustive or that HSM operations drained.
The maintenance DB file has the same fields as the `db` object in the CA
configuration. Do not put a database password in command arguments. On Unix,
the file must have no group or other permissions; on Windows, restrict its ACL.

```sh
bigfoot-acme-slh-index \
  --config /secure/ca.json \
  --maintenance-db-config /secure/maintenance-db.json \
  --maintenance-principal MAINTAINER \
  --writer-principal CA_LOGIN \
  --offline-confirmed --repair
```

Repeat `--writer-principal` for every writer. The command compares the SQL
server/schema identity across preflight and maintenance handles, checks the
configured and durable role v3 and complete order marker, and requires all
ACME tables before constructing the offline store. Use a stable database
endpoint: these comparisons do not pin every later pooled connection to one
server if a load balancer can switch targets. The durable role binds the
logical CA identity, but matching the database name in the CA and maintenance
files does not prove that both DSNs select the same physical server. Verify
the maintenance target independently before any invocation. The tool
suppresses raw SQL errors on its public output because drivers can include
secrets. No PostgreSQL or MySQL execution is qualified by this code.

## SLH proof-v1 on MySQL

When the SLH proof protocol is enabled, MySQL uses a dedicated, bounded SQL
pool for one-time `jti` reservations, certificate-path lookup and
administrative handle creation/consumption. The issuer leaf and each issuer
path are stored under separate SHA-256 based binary keys in the authority
transaction. A lookup limits each value before transfer and bounds the total
bytes and number of rows examined. A one-time operation with an uncertain
COMMIT is accepted only if an invocation-specific marker is read back exactly;
otherwise it fails closed. No bearer or full JWS is stored in these tables.

Run `bigfoot-sql-init` offline for an authority that enables this protocol.
It widens the proof leaf, path and handle tables to `MEDIUMBLOB` when MySQL's
ordinary `BLOB` cannot hold the 1 MiB record bound. Startup checks table
shape, value capacity, strict SQL mode, packet limits and that the separate
proof pool selects the same server and schema as the authority pool. Startup
does not modify the schema. The active source path is not a claim of MySQL
qualification.
SQL pool identity checks do not pin all future connections to one server if a
load balancer may switch targets. Configure a stable endpoint and qualify
concurrent reservations, path writes, deadlocks and interrupted COMMITs on a
real MySQL service before admission.

## MTC SQL CRL storage

An MTC SQL authority stores one direct CRL as JSON of at most 4 MiB. The DER
limit is 3,144,960 bytes; the encoded JSON is measured before each write.
MySQL needs a `MEDIUMBLOB` value column for `x509_crl`. Run the offline SQL
initialization to enlarge the column. Startup inspects the schema, strict SQL
mode and server/client packet capacity without changing the schema. An
existing oversized or malformed CRL prevents startup until explicit offline
repair; the CA never truncates it or presents it as a fresh CRL. A committed
CRL at or above 3 MiB of JSON emits a capacity warning in the CA log. Monitor
that warning and the CRL publication freshness separately.
The stored CRL number and expiry must match the signed DER's CRL Number and
`NextUpdate`. A mismatch is refused before publication and on startup. The
issuer still verifies the DER signature against its configured CA certificate.

The MTC SQL runtime selects one driver for all CA-owned state. ACME, Merkle
journal, completed certificate records, landmarks, checkpoint confirmation,
revocation and publication receipts use the authority database. The signing
view and optional lifecycle state and anchor use separate logical databases
of that driver. The runtime refuses `mtc.journalPath` and `mtc.viewPath` in
SQL mode and compares the physical target identities before admitting them.
It opens no CA-owned bbolt file in this mode.

The SQL owner transition and later critical mutations use conditional SQL
transactions under the pinned owner lease. An uncertain result is read back
exactly; an unresolved external effect blocks owner transfer. The signing
view persists one-shot intents before HSM calls. Its checkpoint, subtree and
CRL signatures are tied to SQL claims. A completed certificate is returned
only after confirmation of its exact persistence effect. Landmark allocation
requires the exact checkpoint confirmed in the same authority store.
An uncertain journal append keeps its SQL claim unresolved if the exact entry
cannot be read back; a temporarily absent entry is not a confirmed failure.

The private tile and checkpoint listener checks the SQL-confirmed head before
serving a journal prefix. The public listener exposes a locally prepared
snapshot only after its exact promotion result is confirmed in SQL. On restart,
it also checks that the snapshot is a prefix of the current SQL-confirmed
head. Previously published, fresh immutable resources may remain available
after owner loss;
revocation has its own freshness requirement. These are source-level controls,
not PostgreSQL/MySQL qualification. The full CA, Guard, mirror, HSM and
recovery paths require execution on real components in the later sequence.

## PoP startup reads

PoP startup reads active slots, orders, accounts, capacity indexes and
metadata with value limits before copying them from SQL into the CA process.
The active PoP order core limit is the configured `maxStoredOrderBytes`;
the separately stored state, index and proof records have their own bounds.
An account record may be at most 2 MiB. A restored account above that limit
causes PoP startup to refuse service until it is reduced offline.
The SQL ACME account key rollover also bounds its second account read and
checks the final serialized account against this limit before its atomic
account and key-index transaction. An oversized restored or concurrently
changed account is refused without truncation or key replacement.
The same bounded read capability is required from the selected storage driver;
there is no fallback to an unrestricted read. PostgreSQL and MySQL limit the
returned value in the query. These limits cover the PoP startup and the
specific bounded metadata reads, not every storage read in the CA.

PoP runtime reads of slots, traces, signed bundles, account indexes and
linked resources use limits before decoding or hashing. Transaction
read-back refuses values above their record limit and an aggregate of more
than 32 MiB before writing. Oversized records require offline diagnosis and
repair; they are not truncated.
PoP account, authorization and certificate reads use the shared SQL record
limits of 2 MiB, 1 MiB and 2 MiB respectively. Challenge reads retain their
separate 4 MiB transport bound.

## Testing classic ACME finalization

Use an empty, disposable database for each engine. The tests create tables,
initialize the order schema and leave synthetic records behind. Never point
them at a deployed CA. Supply connection strings through
`BIGFOOT_SQL_TEST_POSTGRES_DSN` and `BIGFOOT_SQL_TEST_MYSQL_DSN` using
credentials scoped to those databases. Keep the connection strings out of
shell history and logs.

From the `certificates` directory, run

```sh
go test -count=1 -v -run '^(TestClassicSQL.*|TestClassicSigning.*)$' ./acme/db/nosql
```

The transaction tests use the database server clock. They run once per
configured engine and skip when neither connection string is set. Check for
both `postgresql` and `mysql` subtests before claiming coverage of both engines.
Discard the test databases after the run.

## Certificate population revisions

Access the registry through the configured NoSQL adapter. SQL connection
settings for the authority database alone do not relocate a local issuer
registry. Where the shared registry is enabled, independent database sessions
validate the base catalog and issuer revision inside the decision transaction.
One of two competing activations on a common base can win. Inspect the
durable activation by fingerprint before submitting another change. A stale
plan must be prepared and approved again.

The PostgreSQL and MySQL integration tests use separate sessions and a
replica readiness check for issuer activation. Catalog changes do not add
a distributed scheduler. Apply identical operator grants, supported software
and time settings on each node. Storage and transaction limits, statement
timeouts and disk capacity still apply to each deployment. A lost connection
is never a reason to repeat a signing operation.
