<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Private MTC guard and mirror services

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
| `serverName` | TLS identity to verify against `serverCert`; required for a wildcard listener |
| `caPublic`, `mirrorPublic` | Distinct ML-DSA-44 public keys |
| `serverCert`, `serverKey` | PEM TLS server chain and encrypted PKCS#8 private key |
| `clientRoot` | PEM trust roots used for both CA client identities |
| `guardClientCert`, `mirrorClientCert` | Different PEM client chains, pinned by their exact leaf DER fingerprint |
| `guardPath`, `maxReservations` | Guard bbolt file and positive reservation capacity, required for `guard` |
| `mirrorLogPath`, `mirrorStatePath`, `mirrorSigningKey` | Mirror bbolt files and encrypted PKCS#8 ML-DSA-44 key, required for `mirror` |
| `maxEntries`, `maxBatch` | Positive mirror log and checkpoint capacities, required for `mirror` |
| `maxBodyBytes`, `maxConcurrent` | Positive request body and concurrent RPC limits |
| `readHeaderTimeout`, `readTimeout`, `writeTimeout`, `idleTimeout`, `shutdownTimeout` | Positive Go duration strings, for example `"5s"` |

The guard and mirror must use different files and restoration domains. The CA
connects using the separate URLs and client identities in its `ca.json`.
The service validates the client certificate chain and then checks the leaf
fingerprint for its role. A certificate trusted by `clientRoot` alone does
not grant access. TLS 1.3 is required. Only private coordination handlers
are exposed by default.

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
promotion retains only a still-fresh view; anonymous GET never invokes the
private submission RPC. The public source is not qualified for activation
until its deployment and security tests are complete.

Laboratory identifiers remain confined to development and are not migrable.
Allowing a nonlocal listener does not by itself qualify a deployment for
production use.
