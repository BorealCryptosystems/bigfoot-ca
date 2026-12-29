<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# MTC CA configuration

Bigfoot CA accepts one optional `mtc` object at the top level of `ca.json`.
Omitting it leaves ordinary CA startup unchanged. With `laboratory: true`,
the CA, guard, mirror and distribution listeners and destinations must be
loopback. With `laboratory: false`, their explicitly configured addresses
may be nonlocal; TLS authentication and the same authorization checks remain
mandatory. Laboratory identifiers and persistent state must not be reused
for another log identity.
The MTC authority role accepts `bbolt`, `badger`/`badgerv1`, `badgerv2`,
`postgresql` and `mysql`. The journal uses the authority's selected `nosql`
driver. A separate signing view and, when enabled, two lifecycle stores use
the same driver. Guard and mirror storage are independent of the CA driver.
The view must be empty when a new authority role is created. If view
preparation succeeds but authority publication fails, inspect and repair
the two stores offline; startup does not reuse the prepared view for a new
authority history.
When `laboratory` is omitted, its value is `false`; set it to `true` to require
loopback confinement. A nonlocal listener still requires an explicit nonlocal
`address`.

The `caId`, `mirrorId`, `caPublic`, `mirrorPublic` and any `groupPatterns`
are base64 strings in JSON. IDs are the exact bytes of DER RELATIVE-OID
contents, at most 32 bytes. Both public keys are raw ML-DSA-44 public keys.
The CA key and mirror key must be different. `signingKey` references an
encrypted PKCS#8 key file or a configured PKCS#11 key; Bigfoot CA checks
that it can sign with the configured `caPublic`. The mirror's private key
remains with the independent mirror service.

| Field | Meaning |
| --- | --- |
| `provisionerId` | Exact ID of the ACME provisioner assigned to this log |
| `logNumber` | Positive log number within the CA ID |
| `lastLogNumber` | Optional inclusive family limit from 2 through 65535; requires `logNumber: 1` and a newly initialized family |
| `maxActiveLandmarks` | Positive family-wide budget when `lastLogNumber` is set |
| `viewStore` | Independent `nosql` target using the authority database driver; the journal is in the authority database |
| `journalPath`, `viewPath` | Must be empty; these fields cannot select a second CA storage driver |
| `guardUrl`, `mirrorUrl` | Explicit HTTPS destinations for the private coordination RPC |
| `transportRoot` | PEM trust roots for the guard and mirror servers |
| `guardClientCert`, `mirrorClientCert` | Distinct PEM client certificate chains for the two service roles |
| `guardClientKey`, `mirrorClientKey` | Distinct encrypted PKCS#8 client keys; they use the configured CA password |
| `maxEntries` | Maximum number of entries in this log |
| `maxBatch` | Maximum entries prepared in one checkpoint |
| `maxOutstanding` | Maximum ACME order bindings awaiting completion |
| `completionPageSize` | Maximum bindings scanned by one completion step |
| `maxRetries` | Maximum consecutive worker errors before the CA stops; zero stops on the first error |
| `checkpointInterval`, `landmarkCadence`, `landmarkInterval`, `maxLifetime`, `completionInterval`, `transportTimeout` | Positive duration strings, such as `"1s"`; the first five require at least one second |
| `transportMaxRequestBytes`, `transportMaxResponseBytes` | Positive encoded RPC body limits in bytes |
| `caCertificate` | Optional PEM MTC CA certificate required when direct CRLs are generated on revocation |
| `maxCRLBytes`, `maxCRLEntries` | Required positive CRL bounds when `caCertificate` is set |
| `distribution` | Optional private C2SP listener for published checkpoints, landmarks, tiles and entries |
| `public` | Optional separate HTTPS listener for anonymously readable, locally promoted C2SP resources |
| `lifecycle` | Optional ACME MTC renew/rekey validator; requires `distribution` |

The private guard and mirror RPC clients verify each server certificate
against the hostname in its own `guardUrl` or `mirrorUrl`, using
`transportRoot`. A `ServerName` in a TLS configuration injected through the
Go API does not override these two destination names. Their client
certificates and keys remain distinct.

When `distribution` is configured, its fields other than `serverName` are
required. `address`
selects the listener; laboratory mode requires loopback. A wildcard bind
such as `0.0.0.0` or `::` requires `serverName`, the DNS name or IP address
used by the lifecycle client to connect and to verify the TLS certificate.
With a specific bind address, `serverName` is optional and defaults to its
host. The distribution listener cannot reuse the exact CA address and port.
`serverCert` is a PEM server certificate chain covering that server name;
`serverKey` is its encrypted PKCS#8 key, opened with the CA password.
`clientRoot` contains PEM roots for client authentication and `readerCerts`
lists the PEM client certificate chains that may read this log. A reader must
both validate under `clientRoot` and match one configured certificate exactly.
`maxResponseBytes`, `maxConcurrent` and `maxActiveLandmarks` are positive
limits. `readHeaderTimeout`, `readTimeout`, `writeTimeout` and `idleTimeout`
are required positive duration strings; the read timeout must cover the
header timeout. Values are maxima, not allocations made for every request. The
private listener requires TLS 1.3 with verified client certificates. It
serves only a checkpoint that matches the CA's published journal, its local
signature and the independently contacted mirror's verified signature.
The ordinary ACME listener does not expose these distribution resources.

The optional `public` object uses a listener distinct from the CA and private
distribution addresses. It requires `address`, `serverCert`, encrypted
`serverKey`, positive `maxResponseBytes`, `maxConcurrent` and
`maxActiveLandmarks`, and positive `maxCheckpointAge`, `promotionInterval`,
`readHeaderTimeout`, `readTimeout`, `writeTimeout` and `idleTimeout` durations.
The promotion interval must be shorter than the checkpoint age. A wildcard
listener requires `serverName`. `prefixUrl` is the exact HTTPS CA prefix URL;
its optional path is part of the served C2SP paths. The configured
`crlUrl` selects the exact HTTPS CRL resource on the same public listener
origin as `prefixUrl`; it must not overlap the C2SP prefix. The response is
the current direct MTC CRL from the authority's existing CRL slot. An absent
or expired CRL returns 503, and anonymous reads do not sign or mutate state.
`caCertificate` must carry the noncritical C2SP extension
`1.3.6.1.4.1.64829.2.2`. The extension contains a DER SEQUENCE of IA5String
prefix URLs including
`prefixUrl`. Public mode also requires direct CRLs.
The certificate can be prepared offline with
`bigfoot ca init --mtc-ca-certificate` as documented in `cli/docs/mtc.md`.
At startup, the CA checks its exact CA ID, ML-DSA-44 cosigner public key,
critical draft-09 MTC capability for the configured log number and
`maxEntries`, validity, and PKIX chain against its configured roots. A
configuration with more than 2^48−1 entries or a mismatched certificate is
refused before the MTC service starts.
The issuer certificate must carry both `keyCertSign` and `cRLSign` when used
for direct MTC CRLs. Certificates that previously carried only `cRLSign`
are refused by the shared revocation issuer validator; replace them with a
root-signed certificate satisfying draft-09 §5.5 before enabling this path.
The public handler serves only GET resources from its latest locally promoted
checkpoint. Anonymous requests cannot trigger mirror RPCs, signatures or log
mutations; an absent or stale checkpoint returns 503. Publishing entry bundles
reveals certificate subjects, SANs, public keys and issuance activity. Public
activation requires qualification of the complete CA, mirror and client path.

`bigfoot certificate bootstrap-mtc-trust --public` stores a canonical v2
policy only when its version and SHA-256 digest match values supplied out of
band. The public policy contains the pinned CA and mirror HTTPS prefixes,
transport roots and a separate CRL URL, without embedding CRL DER.
`bigfoot certificate retrieve-mtc --public` requires both existing trust-state
files and explicit checkpoint, landmark, time and tile limits. It reads the
same ACME order for standalone and landmark-relative forms. The public
reader compares CA and mirror checkpoints, tiles and entry bundles, checks
the Merkle proof and fetches a current issuer-signed CRL before output. The
entry bundle limit is configurable with `--max-entry-bundle-bytes`; its
default covers the C2SP framing maximum of 256 entries of 65,535 bytes each.
Checkpoint, landmark, entry bundle and hash tile limits apply to decoded
bytes. For gzip responses, the reader separately limits the encoded body to
the decoded resource limit plus one sixteenth of that limit and 1024 bytes.
Gzip streams beyond this local resource limit are refused even when valid.
The private v1 reader continues to use its explicit mTLS identity.

`mtc-https-demo --public` uses a pinned v2 policy and existing trust-state
files. Supply `--trust-state-config`, `--trust-state-anchor`,
`--distribution-timeout`, `--max-checkpoint-age`, `--max-future-skew`,
`--max-checkpoint-bytes`, `--max-landmark-bytes`,
`--max-active-landmarks` and `--max-tile-requests`. Its policy and PEM bundle
limits can be selected with `--max-policy-bytes` and `--max-bundle-bytes`.
Startup checks both representations against one public checkpoint, current
CRL and the same certificate body before listening. Each TLS client still
needs its own MTC validation policy.

The `lifecycle` block requires an encrypted PKCS#8 `clientKey` and matching
`clientCert` explicitly present in `distribution.readerCerts`. The client
trusts the distribution server through `transportRoot`. Set `stateStore`
and `anchorStore` to two distinct targets of the authority's `nosql` driver;
leave `statePath` and `anchorPath` empty. For an embedded MTC authority,
follow the [first-start procedure](README.md) with `--initialize-local-store`
once on new reserved stores. Local lifecycle stores are initialized only
when both are empty and contain no other tables; an asymmetric or occupied
pair is refused. For PostgreSQL or MySQL, prepare the two trust tables
offline with `bigfoot-sql-init --store lifecycle-state` and `--store
lifecycle-anchor`, each with its own inspected target digest and
initialization database configuration. Back up and restore the stores as
separate domains. SQL MTC authority state, including the journal and signing
view, remains in SQL databases without a local bbolt file.

With `policyFile` omitted, `policyDigest` is the base64 SHA-256 digest of the canonical version-1 trust
policy encoded from the configured CA ID, log
number, mirror ID, ML-DSA-44 public keys, direct-key mode and MTC limits.
Startup refuses a digest mismatch or a missing half of the durable state.

For an explicitly versioned cosigner policy, set `lifecycle.policyFile` to
the local generic-policy JSON file and pin its exact bytes independently
with `policyDigest`. The file is bounded by `maxPolicyBytes`. It must select
`Distribution: "c2sp-private"`, the same `AuthorityID`, CA ID and log, and
authorize the configured CA and active mirror under its quorum. Construct
the canonical policy with `transport.EncodeGenericTrustPolicyV1` and retain
its format and limits. Startup rejects expired or lower-version policies
and different bytes at the same version. An explicitly configured higher
version advances the existing trust store; it does not replace its CA/log
identity or erase checkpoints. Existing strict-policy stores are not
converted implicitly. See [mirror replacement](MIRROR_CHANGE.md) for the
stopped-writer procedure and explicit client trust updates.

`maxPolicyBytes`, `maxCheckpointBytes`, `maxLandmarkBytes`,
`maxActiveLandmarks` and `maxTileRequests` bound authenticated distribution
validation. `maxCheckpointAge` and `maxFutureSkew` bound signature freshness.
`maxProofBytes` and `maxProofHeaderBytes` bound the old-key JWS;
`maxProofLifetime` and `proofClockSkew` bound its time claims. The maximum
proof lifetime must be at least one second because proof timestamps use
whole Unix seconds. The Bigfoot ACME client uses 120 seconds by default;
`bigfoot certificate issue-mtc --proof-lifetime` selects a shorter lifetime
when the CA policy requires it. The selected lifetime must be a whole number
of seconds and must not exceed the CA's configured maximum.
The replay identifier is retained through the accepted `exp + proofClockSkew`
window. All limits are explicitly configured; no proof buffer is
preallocated to its maximum.
`maxReplayRecords` is the required maximum number of persistent proof
identifiers. Expired records are deleted transactionally at startup and when
a new proof is reserved. If all slots still hold unexpired proofs, new
lifecycle requests
fail closed until a slot expires or the operator raises this configured
capacity. A reservation reads and copies the complete replay table through
`nosql.List` under the local order lock, then parses every row. For a database
written only by this CA, the retained row count is at most the configured
`maxReplayRecords`; CPU, temporary memory, and lock time therefore grow with
that value. Choose the value with the available memory and expected request
rate in mind. A database modified externally or containing oversized corrupt
rows can require more memory before the startup integrity check refuses it;
the configuration limit is not a byte limit on arbitrary database content.

All fields without an `optional` description are required when `mtc` is
present. Invalid or duplicate `mtc` fields are refused before a journal is
opened. Startup also refuses an absent or non-ACME provisioner, mismatched
CA signing key, shared client identity, unreachable guard or mirror, and
divergent durable state. The journal and local cosigner view are reconciled
before the CA serves MTC orders. Checkpoint, landmark and ACME completion
services run under the CA supervisor. A terminal service error closes MTC
admission and stops the CA. Configuration reload for an MTC CA requires a
full restart so an issuer cannot retain an old authority.

The guard and mirror must be separately configured with their own durable
stores and mTLS server identities. Their private coordination handlers are
provided by `mtc/transport` and can be launched using
`bigfoot-ca mtc-service` as documented in [LABORATORY_SERVICE.md](LABORATORY_SERVICE.md).
The CA configuration does not launch those services. A valid MTC certificate still needs independent proof and trust
validation by its relying party. The experimental `mtcLifecycle` ACME
extension is available only while `lifecycle` is configured and all MTC
services are active. It binds an old-key JWS and the exact previous MTC
certificate to a new ACME order, CSR, account and CA identity. `renew`
requires the same subject key and identity; `rekey` requires a different
subject key. A conventional ACME order without the extension remains a
separate issuance. The nonlocal listener capability is distinct from a
production qualification of the MTC system, which requires its own deployment
and security evidence.

## Automatic log families

A new family uses the selected nosql driver for its catalog, journal entries
and ACME records. It supports the same local and shared drivers listed above.
The CA certificate must authorize the configured log range and per-log
`maxEntries`. Initialize the independent signing view before the authority;
shared stores use the existing offline schema and principal initialization
commands. No existing single-log store or incompatible family is migrated.
PostgreSQL and MySQL remain optional nosql providers, not mandatory services.

Configure the guard and mirror with the same range and capacity. Shared CA
stores require their existing v2 protocol (`fencedProtocol: true`). A family
retains one authority owner and one independent view; selecting a log does
not create another database connection, process or ownership protocol.

Once a full checkpoint is confirmed, the CA advances to the next configured
log without waiting for the final landmark. Completion and landmark services
finish the closed log independently. At the last configured log's capacity,
new appends fail; existing certificates and proofs remain readable. An old
operation never moves silently to another log. A failed current writer closes
new issuance while the family's historical read services remain available;
ordinary proof freshness and certificate validation rules still apply.

Public and private distribution paths select the exact log number. A read
never initializes a future log, appends, signs or retries a PKI operation.
For shared stores, checkpoint and publication confirmations are bound to that
origin. The existing CLI issuance, renewal, rekey and revocation operations
use the same API and SDK paths. Renewing or rekeying an old certificate can
create a new order in the current log; fetching its old result returns the
original leaf.
