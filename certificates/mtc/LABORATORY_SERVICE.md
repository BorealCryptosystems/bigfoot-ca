<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Private MTC guard and mirror services

For an existing single-log mirror whose signing key changes, follow the
[local mirror replacement procedure](MIRROR_CHANGE.md). A new key requires
a new cosigner ID; changing configuration alone does not update its durable
binding. The procedure preserves the existing journal and provides a
read-only command for retrieving a lost preparation result.

Run one guard and one mirror as separate `bigfoot-ca` processes, each with its
own configuration and bbolt files:

```text
bigfoot-ca mtc-service guard.json --password-file service-password.txt
bigfoot-ca mtc-service mirror.json --password-file service-password.txt
```

The password decrypts the service TLS key and, for the mirror, its ML-DSA-44
cosigning key. The command reads at most 4 KiB from the password file and
clears that input buffer after use. It has no interactive password fallback.
The service stops on an interrupt, drains active requests within the
configured deadline, then closes its store. An incomplete drain returns an
error instead of closing the store while a handler may still use it.

The JSON configuration is limited to 1 MiB and rejects duplicate, unknown
and trailing fields. It requires an exact `role` of `guard` or `mirror` and
an explicit listener `address`. `laboratory: true` confines that address to
a literal loopback IP such as `127.0.0.1:8444`. With `laboratory: false`,
the listener may bind a nonlocal IP or hostname. A wildcard bind such as
`0.0.0.0` or `::` requires `serverName`; the server certificate must cover
that name. The CA uses a separate HTTPS URL for each service and verifies
the peer against its configured transport root. Binary IDs and ML-DSA-44
public keys are base64.
If `laboratory` is omitted, its value is `false`; set it to `true` to enforce
loopback confinement. Listening on a nonlocal address still requires an
explicit nonlocal `address`.

| Field | Meaning |
| --- | --- |
| `caId`, `mirrorId`, `logNumber` | Exact CA and mirror identities and log number |
| `lastLogNumber` | Optional last log number of a new family, from 2 through 65535; requires `logNumber: 1`; select the same protocol mode as the CA |
| `serverName` | TLS identity to verify against `serverCert`; required for a wildcard listener |
| `caPublic`, `mirrorPublic` | Distinct ML-DSA-44 public keys |
| `serverCert`, `serverKey` | PEM TLS server chain and encrypted PKCS#8 private key |
| `clientRoot` | PEM trust roots used for both CA client identities |
| `guardClientCert`, `mirrorClientCert` | Different PEM client chains, pinned by their exact leaf DER fingerprint |
| `guardPath`, `maxReservations` | Guard bbolt file and positive reservation capacity, required for `guard` |
| `mirrorLogPath`, `mirrorStatePath`, `mirrorSigningKey` | Mirror bbolt files and encrypted PKCS#8 ML-DSA-44 key, required for `mirror` |
| `maxEntries`, `maxBatch` | Positive mirror log and checkpoint capacities, required for `mirror` |
| `maxBodyBytes`, `maxConcurrent` | Positive request body and concurrent RPC limits |
| `fencedProtocol` | Optional private RPC v2 mode with generation-bound effect identities; defaults to `false` |
| `readHeaderTimeout`, `readTimeout`, `writeTimeout`, `idleTimeout`, `shutdownTimeout` | Positive Go duration strings, for example `"5s"` |

The guard and mirror must use different files and restoration domains. The CA
connects using the separate URLs and client identities in its `ca.json`.
The service validates the client certificate chain and then checks the leaf
fingerprint for its role. A certificate trusted by `clientRoot` alone does
not grant access. TLS 1.3 is required. Only private coordination handlers
are exposed by default.

With `fencedProtocol: true`, the service accepts only private v2 effect RPCs.
Each effect carries a generation, a unique ID and a digest of its inputs. The
service persists a one-shot intent and the exact successful response for
lookup after a lost reply. An unresolved effect prevents later effects and
generation advancement; it is never retried by elapsed time. This mode can
start only on an empty v1 store or a store already marked v2. The mark is
durable, and reopening the store with the v1 handler is refused. If `public`
is configured, the mirror exposes the private v2 promotion and restoration
routes to the authenticated CA client. A promotion requires the CA's exact
SQL-confirmed checkpoint proof and one-shot claim; the mirror verifies both
signatures, its local tree and the note before publishing a durable snapshot.
After restart, anonymous reads remain unavailable until the CA supplies the
matching completed SQL result through the private restoration route. The
mirror does not run local periodic promotion in this mode. Selecting v2 on
the service does not enable SQL MTC issuance on the CA.

The mirror role may select an explicit `public` object. Its `prefixUrl` is the
exact HTTPS mirror prefix URL; its optional path precedes the origin-derived
mirror resource path. It binds a separate
TLS 1.3 HTTPS listener with no client certificate requirement and exposes only
GET checkpoint and tile resources from the mirror's locally promoted durable
view. Its fields are `address`, optional `serverName`, `serverCert`, encrypted
`serverKey`, positive `maxResponseBytes` and `maxConcurrent`, plus positive
`maxCheckpointAge`, `promotionInterval`, `readHeaderTimeout`, `readTimeout`,
`writeTimeout` and `idleTimeout` duration strings. The promotion interval must
be shorter than checkpoint age. The public address must differ from the
private address; laboratory mode still confines it to loopback. Failed
promotion preserves the previous published prefix. Checkpoint responses require
a fresh publication; immutable tiles within that prefix remain readable after
its checkpoint age expires. Anonymous GET never invokes the private submission
RPC. The public source is not qualified for activation
until its deployment and security tests are complete.

For `fencedProtocol: true`, `promotionInterval` may be omitted and does not
start a local promotion timer when supplied. The CA owns
promotion and restoration. A restored snapshot keeps its original promotion
time; a snapshot older than `maxCheckpointAge` is unavailable until a new
claimed promotion succeeds. A lost CA claim or result never authorizes the
mirror to create another promotion by itself.

## Log families

Setting `lastLogNumber` selects a family in new files. Existing single-log files
and incompatible family layouts are refused without conversion. The guard
requires `maxEntries` and `maxReservations >= maxEntries`; the mirror requires
`maxBatch <= maxEntries`. These limits apply per log. One owner holds each
physical file, and request limits remain shared across the service.

Private local-family RPCs use `/internal/mtc/guard/{logNumber}/...` or
`/internal/mtc/mirror/{logNumber}/...`. With `fencedProtocol: true`, they use
`/internal/mtc/v2/guard/{logNumber}/...` and
`/internal/mtc/v2/mirror/{logNumber}/...`, with the same mTLS role requirements.
The mode is fixed at initialization; there is no fallback or conversion.
Receipts are separated by log, while owner generations remain service-wide.
Reading a future log does not initialize it. A mutating request may initialize
only the next consecutive log, after its predecessor has a complete checkpoint
at the configured capacity. Closed logs cannot accept further entries.

A family mirror can use the same `public` configuration. Public paths are
`{prefixUrl}/{lowercase SHA-256 of log origin}/checkpoint` and the corresponding
`tile/...` paths. The existing promotion timer verifies local entries, both
cosignatures and the root before persisting the served prefix. It processes
the current log first and then outstanding closed logs, without signing.
A local cursor avoids rescanning completed closed publications after restart;
it is not a cross-process coordination mechanism.

Persisted prefixes are immediately readable after restart without another
promotion. Their original publication times and any refreshed signature pair
remain in effect: restarting does not renew freshness. A closed log retains its
exact published note. Each GET uses a read-only view and cannot create a log,
advance the publication cursor or invoke the signing key. A blocked current
signer does not lock historical public reads.

Configure the same family range and capacity in the CA. Shared CA stores
use `fencedProtocol: true`; local CA stores use `false`. A shared family
publishes only after the CA has confirmed the exact checkpoint and completed
its publication effect. The mirror independently verifies that receipt before
exposing its own prefix. Anonymous reads do not invoke either signing key.

The existing [mirror replacement commands](MIRROR_CHANGE.md) select the current
family log, keep closed logs and their original signatures, and retain the CA
identity and log numbering. Stop the CA and mirror writers before using them.

Laboratory identifiers remain confined to development and are not migrable.
Allowing a nonlocal listener does not by itself qualify a deployment for
production use.
