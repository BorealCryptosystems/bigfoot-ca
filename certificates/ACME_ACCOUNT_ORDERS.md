# ACME account order lists

The account `orders` URL returns an RFC 8555 object:

```json
{"orders":["https://ca.example/acme/provisioner/order/id"]}
```

An empty list is `{"orders":[]}`. Only orders belonging to the authenticated
account are returned. Each request is a JWS POST-as-GET with an empty
payload. The protected JWS `url` must match the request URL, including the
raw query. The first request has no query. If more entries are available,
the response has one `Link: <URL>; rel="next"` header. Its URL is the same
account `orders` resource with one canonical `cursor` query value. The
client signs that exact URL on the following request. A cursor cannot be
used for another account, repeated, omitted after `?cursor=`, or changed
outside the JWS. Other ACME routes reject queries.

The server scans at most 16 index entries per page, newest first by the
persisted creation second and then order ID. It includes unexpired
`pending` and `ready` orders, orders still recorded as `processing`, and
retained `valid` orders. It omits
`invalid` orders. An empty page may still have a `next` link. A full page
may also have a `next` link whose successor is empty: detecting the end by
looking ahead would exceed the scan bound. The list does not change order
status. Concurrent
creation and status changes can alter what a later page shows. A client
that cannot finish its bounded traversal must treat a lost `newOrder`
response as uncertain and must not automatically create another order.

With a shared SQL store, direct status checks and the v3 list use the SQL
server clock. ML-KEM PoP finalization uses that clock for its initial expiry
decision, and its durable reservation checks the deadline again inside the
SQL transaction. Expiry transitions and a new `pending` to `ready` transition
recheck the relevant deadlines inside the SQL transaction after comparing
the account, order and authorizations. A `ready` order becomes `invalid`
when a previously valid authorization expires. Published `valid` orders retain
their historical result. Unresolved issuance can outlive ACME authorization,
as described below.
Embedded stores use the process clock in UTC, truncated to whole seconds
for order decisions. Before a local PoP update with a deadline, the store
checks the untruncated process time again and rejects a reached deadline.
On shared SQL stores, published `valid` orders derive their retention
timestamp from the SQL server clock.
For shared SQL stores, terminal order cleanup also requires a versioned
retention anchor. The cleanup worker writes this anchor only after it reads
the committed terminal state, binding it to the exact state bytes, account,
order and status. Deletion waits for both the order's retention deadline and
at least 30 days from that observation, or a longer configured period.
Terminal orders without an anchor, including older records, are observed and
anchored first; they cannot be deleted on that pass. A terminal state change
removes the old anchor in the state transaction, so the new state must be
observed again. The anchor is deleted atomically with the order. SQL server
clock monotonicity across failover remains an operational requirement.

The v3 list reads only compact index records, not order cores or proof
details. Invalid, missing, oversized or cross-account index entries cause
an error; the server does not return a
partial success. `acmeOrderLimits.maxConcurrentLists` bounds simultaneous
list reads per CA process (default 16, maximum 1,024). A saturated process
returns the ACME `rateLimited` problem. The aggregate limit grows with the
number of CA instances and is not a shared SQL quota.
The exported Go methods `GetOrdersByAccountID` and
`GetAllOrdersByAccountID` are bounded projections for internal callers.
They scan at most 2,048 keys, then return an error instead of truncating.
Their order is newest first, and they do not update statuses.
`GetAllOrdersByAccountID` includes
all indexed, still retained states including `invalid`; the public ACME
list applies the visibility rule above. Consumers requiring all pages must
use the paged API.

## Storage initialization

[Explicit initialization](../docs/local-authority-store.md) of a new local
authority creates empty v3 account order index tables, then
publishes the v3 order marker, quota policy and durable authority role in
one transaction. A new SQL authority
requires offline initialization with `bigfoot-sql-init` before CA startup.
Before publishing the local role, startup creates the complete CA, ACME and
administration table inventory, including SLH proof tables even for other
profiles and administration tables when administration is disabled. On a
later local startup it verifies every expected table and the v3 marker in
read-only preflight; a missing table is not recreated.
The initializer refuses a populated schema. A missing or invalid v3 marker
blocks CA startup and account order operations. Backfill from older ACME
order schemas is not supported. Restore the authority and all related
issuance state together so consumed intents cannot be reintroduced.

Use a new storage file or directory for a local authority. Before creating
the role table, startup rejects any logically visible bbolt bucket or Badger
key; after that creation it requires the role table to be the only empty
object. This check does not prove that old Badger values or tombstones have
been physically erased. Do not recycle a former store to protect old secrets.
If storage fails after the first table is created, keep the CA stopped and
inspect or recreate the incomplete store offline; a retry is not assumed to
be safe.

The Bigfoot account orders client accepts the RFC object and follows the
same-resource `cursor` links described here. It does not accept a bare
array. Its link rules describe this server pair; they do not establish
interoperability with every RFC 8555 server that paginates differently.

## Offline audit of the v3 compact index

When the split order schema is active, build
`go build ./cmd/bigfoot-acme-orders-v3-index` from `certificates`. Stop every
CA writer and signer, take a consistent backup, and run the command with an
absolute, regular, owner-only CA configuration file.

On Linux the file must belong to the effective user and have no group or
other permissions. On Windows its owner must be the current user and its DACL
may grant access only to that user, LocalSystem and Administrators. The same
rule applies to the separate SQL maintenance file. Configuration paths must
contain no symbolic link or reparse point. The command reads each file from
the checked open handle; it does not reopen the path for parsing. Normal mode scans
both durable order cores and the compact index in bounded pages without
application-level mutation or DDL. Opening or closing bbolt/Badger may still
perform the storage engine's internal recovery or housekeeping. `--repair`
inserts only a missing index entry if the
order core, mutable state, quota reservation and referenced details validate.
Malformed, conflicting or orphaned index rows remain untouched and require
separate operator investigation. The command never creates or deletes an
order and never replays issuance. An interrupted repair may have inserted
some proven entries; rerun the audit before resuming service.

```sh
bigfoot-acme-orders-v3-index --config /secure/ca.json --offline-confirmed
bigfoot-acme-orders-v3-index --config /secure/ca.json --offline-confirmed --repair
```

For PostgreSQL or MySQL, use a separate maintenance login in an owner-only
JSON file with the same database configuration fields as the CA's `db`
object. Disable every CA writer login, close its sessions, and supply the
complete inventory. The driver checks the listed logins and target schema;
it cannot prove the inventory is complete or that external signers stopped.
Do not place the database password in command arguments. For example:

```sh
bigfoot-acme-orders-v3-index \
  --config /secure/ca.json \
  --maintenance-db-config /secure/maintenance-db.json \
  --maintenance-principal MAINTAINER \
  --writer-principal CA_LOGIN \
  --offline-confirmed --repair
```

Repeat `--writer-principal` for every login that could write this authority.
The command refuses a missing or mismatched v3 role or completion marker.
Use this command only on an initialized v3 store with all writers stopped.
It cannot initialize an empty store or upgrade a previous schema.

## Issuance recovery after expiry or account deactivation

A classic or SLH order retains its one-use signing claim while the result
is uncertain. If the exact complete certificate and its authority-store
record are verified, recovery may publish the historical result as `valid`
without another signature. An expired order cannot acquire a new claim, and
a deactivated account cannot authorize new requests. Certificate revocation
is managed separately from the order status.

For SQL classic issuance, publication requires the transactionally timed
signing-start record (version 2) and the exact signed result (version 3).
The result does not assert that signing finished before order expiration.
For SLH issuance, the engaged intent and version 3 result bind the one-use
claim to the exact chain. The result completion timestamp records an
observation after signing; it is not a new authorization decision. Older
in-flight proof records are not promoted automatically. Stop writers and
investigate them offline before repair; do not repeat the signing call.

For KEM issuance, the rules below separate the ACME order state from
the outcome of the signing operation. They apply to both ML-KEM and
composite KEM subjects.

For MTC on shared SQL, reserving a new order requires a v3 order state,
an active account and valid authorizations, all compared in the same
transaction as `ready` to `processing`. The SQL server clock is checked
after those comparisons. The later submission marker only recognizes this
reservation; it cannot turn an older SQL `ready` order into `processing`.
This reservation alone does not authorize a new subtree HSM signature.
For SQL MTC completion, each new CA or mirror subtree signature needs a
separate one-use claim bound to the account, order, request and effect on the
authority's pinned SQL lease. Reading an already completed effect does not
create a new claim. A new certificate persistence claim is bound to the
validated DER and its exact CA and mirror claims. While the account and order
remain authorized, it compares those conditions in the same SQL transaction.
After expiration or deactivation, it requires both earlier engagement markers
for this order and both completed SQL signature results, compared atomically
with the persistence claim. A signature made for another order cannot authorize
this historical path. A stored certificate is reconciled from its existing
claim without starting another signature. The durable engagement markers are
retained for audit and reconciliation; their long-term retention and capacity
policy must be set before enabling the SQL MTC service.

For a SQL MTC order marked `invalid` after a certificate was already issued,
the completion service may record the historical `valid` result. It requires
the exact completed Kind 12 SQL result, the journal DER, its structural and
cryptographic verification, the exact authority certificate and original
ACME provisioner attribution. The account status remains unchanged. The
authority certificate is written conditionally and never overwrites a
different serial value; the ACME certificate, serial index and order status
change in one SQL transaction. A missing provisioner or unsupported trust
profile leaves the order in reconciliation. This historical check does not
establish the physical HSM completion time or the certificate's present
validity or revocation status.

SQL MTC order cleanup requires a terminal reconciliation marker written only
after the journal's exact ACME reference has been removed. An invalid order
with any durable CA, mirror or certificate persistence engagement remains
stored for reconciliation. The marker is removed with the order; engagement
records and the authority certificate are retained by their own lifecycle.
If the process stops after removing the journal reference but before writing
the marker, cleanup keeps the order. An operator must diagnose that gap and
repair it explicitly; absence of the reference alone never authorizes purge.
The completion service reads back the journal reference after removal before
writing the marker. The SQL store cannot verify that separate bbolt fact in
its transaction, so callers of the marker API must preserve this ordering.
All ACME-side MTC SQL order reservations, lifecycle proof reservations,
terminal markers and cleanup require the active authority SQL fence. The
authority store compares its ownership generation in the same transaction
on the pinned lease; a preliminary health check alone never authorizes a
write. The older `CompleteMTCOrder` API is limited to embedded stores.
Shared SQL records a completed order only through the exact certificate,
authority provenance and completed persistence effect checked by
`RecoverIssuedMTCOrder`. The SQL completion service retains the original
provisioner binding for that path. These controls do not activate the SQL
MTC service while its other continuity dependencies remain unresolved.

MTC revocation on shared SQL requires an active continuity controller and
authority lease before changing the revocation record. The record and
continuity state are committed under the pinned lease; CRL publication is
a separate fenced operation and may need reconciliation after an error.

## KEM enrollment with ACME PoP-01

Bigfoot CA 0.4.0 uses one ACME directory per provisioner and one experimental
wire protocol, [draft-ietf-acme-pop-01](https://www.ietf.org/archive/id/draft-ietf-acme-pop-01.html).
There is no second directory for an older dialect. Use a fresh 0.4.0 KEM
store. The service does not resume orders or convert records from prior
releases. See the [client and provisioning guide](../cli/docs/ml-kem.md)
for the required keys, credentials and configuration.

* Discover `meta.popSupported: true` on the selected ACME directory. This
  requires explicit provisioner policy, a ready PoP store and a KEM issuer.
  The MTC provisioner does not provide this capability. The flag does not
  grant use of every profile.
* Sign a `newOrder` payload with the account key. Include DNS or IP identifiers,
  exactly one `{"type":"pop","value":""}` identifier and a `popKey` string
  containing the complete DER SubjectPublicKeyInfo in unpadded base64url.
  The service determines the profile from this key. It refuses a reused
  account key, an unsupported key (`badPopKey`) or a disallowed profile
  (`popKeyRejectedByPolicy`). Null, duplicate or ambiguous method fields
  cannot turn the request into a conventional CSR order.
* Retain the exact signed payload bytes and the validated order URL. Use
  authenticated POST-as-GET for observation. A lost response does not
  authorize another order. Before decapsulation, match the challenge
  `key` to the requested key and validate `challenge_ciphertext` against
  the selected profile. The proof covers the hash of the original payload,
  including whitespace. Never reconstruct it from a parsed object.
* Send the `proof` string in a signed JSON object to the challenge URL.
  Extra members are ignored. A syntactically invalid proof is `malformed`.
  A well-formed but incorrect proof returns HTTP 200 with an `invalid`
  challenge and `badPoP`. Inspect the challenge status before proceeding.
  The server retains a SHA-256 verifier of the expected proof instead of
  retaining the MAC key. The first cryptographic check consumes the verifier
  on success or failure. The account must belong to the exact provisioner ID.
  A key rollover before the signing claim requires a new order and a fresh
  proof, even if the old account key is subsequently restored. After the
  claim, a rollover neither authorizes another signature nor erases an
  existing result. Observe the original order before taking further action.
* Once every authorization is valid, POST a JWS whose decoded payload is
  `{}` to the order's `finalize` URL. JSON whitespace is allowed. An empty
  byte string, `{"pop":true}`, any member including `csr`, or trailing data
  is `malformed`. Before authorization completes, a premature `{}` returns
  HTTP 403 with `orderNotReady`. Repeating `{}` on a valid order returns its recorded
  result. Check the exact subject SPKI, authorized names, issuer chain and
  `keyEncipherment` usage on the certificate.

There is no RFC 9883, CMP, or offline KEM enrollment operation. Neither
`/kem/enroll`, `/kem/operations/{id}` nor `/kem/cmp` is mounted, including
under `/1.0`. The native `POST /sign` and `POST /1.0/sign` JSON signing
envelopes accept only `csr`, `ott`, `notBefore`, `notAfter` and
`templateData`. Unknown or duplicate envelope members and trailing data
are rejected before token authorization. The classic JSON path is limited
to 36 MiB. Composite and SLH paths use their configured limits. Adding
an enrollment selector to a valid signing request is an error.
A KEM subject cannot sign a CSR.

## KEM recovery and offline diagnosis

A 0.4.0 trace records the request, profile and method revisions, issuer,
serial reservation and policy decision. A reservation does not authorize
a signature. The atomic `engaged-v3` transition authorizes one signer call.
The exact signed chain is recorded before authority storage. Before
engagement, invalidation can release the reservation without allowing its
old owner to sign. After engagement, expiration or deactivation can make
the order `invalid` while the PKI result is still uncertain. An inactive
account cannot read the order. An unresolved incident retains capacity.
An invalid order never becomes valid through offline repair.

Stop all writers, including other CA processes. Keep database paths and
their ancestors under exclusive operator control. Use a local SoftCAS
and software KMS, a private CA configuration and a bbolt or Badger v1/v2
store. Badger requires file I/O mode. Supply fresh backup and report paths
in private directories. Run the tool under the approved maintenance
identity. For example, with values set by the operator, run

```sh
bigfoot-pop-repair --config "$CONFIG" --order "$ORDER_ID" \
  --backup "$BACKUP" --report "$REPORT" --operator "$OPERATOR"
```

Use `--password-file` if recovery needs a protected issuer password file.
The tool backs up the store, displays the local diagnosis and requires
the displayed confirmation digest in the same session for a mutation.
It checks the state again before acting.

| Action | Meaning |
| --- | --- |
| `invalidate-reserved` | Invalidate an unengaged reservation and fence its original owner. |
| `recover-signed` | Verify and recover the exact signed DER for a still eligible order without a new signature. |
| `resolve-incident` | Verify the same DER, authority provenance and revocation state, archive the receipt and release incident capacity. The serial stays reserved. No ACME certificate is published. |
| `conserve` | No automatic mutation is allowed. The tool reports this condition and exits with an error. A `resolved-v3` receipt identifies an already reconciled authority-only result. |

If an operation is interrupted, obtain a new diagnosis before any action.
An absent record, an unreadable store or a restored backup alone cannot
prove that no signature was made. Do not reissue on that basis.

## Cancellation and recovery in the Go client

Use `NewOrderContext`, `ValidateKEMChallengeContext`, `GetOrderContext`,
`FinalizePoPOrderContext` and `GetCertificateContext` with an explicit
deadline covering nonce acquisition and the signed request. Use
`NewTrackedOrderContext` for a CSR order whose validated Location must
survive an unreadable response. It requires HTTP 201 and a valid order.
The other operations on the client keep their original resource policy.

A canceled operation may already have reached the server. Check for
`ACMEOrderCreationUncertainError` before deciding how to handle the
underlying error. Keep its validated `OrderURL` if available and query
the order under the same account. A missing URL is inconclusive.
Never repeat a mutation just because its response was lost.
