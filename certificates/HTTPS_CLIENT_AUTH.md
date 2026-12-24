# CA HTTPS listeners and client certificates

Every CA configuration requires `address` for the API HTTPS listener,
`acmeAddress` for a separate ACME HTTPS listener, and `acmePublicURL` for
the public HTTPS origin emitted in ACME links. The two listen addresses
must be distinct and must not overlap another active listener. The public
origin may use a different port from the ACME listen address. For example:

```json
{
  "address": ":9000",
  "acmeAddress": ":9001",
  "acmePublicURL": "https://ca.example.com"
}
```

API, admin, SCEP over HTTPS, health and version are on `address`; ACME
routes `/acme` and `/2.0/acme` are on `acmeAddress`. A request with a
`Host` outside the configured public ACME origin is refused. Proxies must
preserve the public Host header. With a database, ACME route patterns remain
installed so an administrator can add a provisioner later; an absent
provisioner returns 404 and exposes no directory. `bigfoot ca init` requires `--acme-address` and
`--acme-public-url` (or their interactive answers); `--with-ca-url` still
describes the API URL in `defaults.json`. For Bigfoot CA 0.4.0, set
both ACME fields in the generated configuration before
[initializing the authority](../docs/local-authority-store.md). Helm
deployments must expose the ACME service port and route ACME paths to it.

Set `"requireClientCertificate": true` in `ca.json` to require mutual TLS
on both CA-managed HTTPS listeners. The default is `false`. The option is
rejected for an MTC CA. It does not change the MTC guard, mirror, or private
distribution connections.

```json
{
  "requireClientCertificate": true
}
```

The CA uses its configured root certificates as client trust anchors. A
client must present a certificate chaining to one of those roots with the
TLS client authentication usage. The CA also needs a configured built-in
durable database for revocation checks. An injected `SimpleDB` or unknown
database adapter is refused before the listeners open. It checks the
presented client certificate against the exact DER stored by this CA under
its serial number, using a bounded 4 MiB read, then checks the CA's own
revocation table with the same read bound. Only a missing revocation row
means active; a storage error or oversized row refuses the request. Both
checks run on every HTTPS request except `GET /livez`, including requests on
persistent connections. A revoked certificate or failed revocation lookup
refuses every other request.
The leaf certificate's validity period is also checked on every request,
including `GET /livez`, because a persistent TLS connection can outlive its
client certificate.
The built-in certificate writers atomically require an unused serial when
storing a leaf. Another certificate cannot replace the DER or attribution
already stored under that serial. This check happens after signing in the
ordinary API paths; a collision fails the response and requires investigation.
Certificates recorded only by an external linked CA are not present in this
local register and cannot authenticate to these listeners in strict mode.

The requirement applies to every HTTPS route on both listeners: direct
API, administration, SCEP over HTTPS, health, version, ACME directory,
nonce and all other ACME operations. A probe or ACME client without a client certificate
cannot access those routes. Arrange the initial certificate issued and
recorded by this CA through an authorized channel outside this HTTPS
listener before enabling the
option. TLS authentication does not grant issuance or administration
rights; each route still applies its own authorization policy.

When strict client authentication is disabled, a TLS client certificate
used by `/renew`, `/rekey`, certificate self-revocation, SSH identity
renewal or the SSH host list must still have a verified TLS chain and be
within its validity period at the time of the request. A
configuration supplied through `WithTLSConfig` must trust the intended
client issuers; merely requesting a client certificate does not authorize
these operations. The TLS possession paths for X.509 renewal, rekey and
self-revocation, and the SSH host list also require the exact client
certificate DER in the local issuance register. Without a local record,
the TLS certificate path is unavailable. A LinkedCA deployment can use
an explicit authorized token for renewal or revocation; the SSH host list
has no certificate-token substitute. Token-based operations retain their
own authorization. For SSH renewal and rekey, a presented TLS identity is
checked before the one-time SSH token is consumed. Omitting that identity
keeps the token-only path available.

When `/ssh/sign` includes `identityCSR`, the SSH token must authorize both
the SSH certificate and the X.509 identity before either signing operation.
The signatures remain separate operations: a later signing or storage error
can still leave an issuance result to diagnose and recover operationally.

`GET /livez` is a process liveness response on both HTTPS listeners. It
requires the normal TLS handshake, a client certificate, a verified trust
chain, certificate validity and proof of possession in strict mode. It does
not query the database for revocation and returns only a constant response,
including during configuration reload. Other methods, query strings and
path variants do not receive this exception. A holder of an otherwise valid
but revoked or unrecorded client certificate can receive HTTP 200 from
this one route;
requests admitted to other routes continue to check revocation before
reaching a business handler. Requests rejected by the listener gate or ACME
Host check do not reach that check. Use
`/health` for readiness: it requires a revocation check while the listener
is ready and returns 503 from the gate during reload. On the ACME listener,
`/livez` also requires the configured
public ACME `Host`; a request for another authority receives HTTP 421.

For the CLI, select `--client-cert` and `--client-key` as a pair. Add
`--client-key-password-file` for an encrypted key. The [service identity guide](../docs/service-identities.md)
covers context defaults, origin checks, enrollment before enforcing mTLS,
account recovery and the distinction between token renewal and peer authentication.
A supplied renewal authorization is always checked, including when a separate
client certificate has been presented. Invalid proofs cannot select a fallback identity.

The bundled Docker image runs `bigfoot ca health` as its health check.
When strict client authentication is enabled, mount an already issued
client certificate and private key, then set `BIGFOOT_HEALTH_CLIENT_CERT`
and `BIGFOOT_HEALTH_CLIENT_KEY` to their readable PEM paths. The command
rejects a missing half of the pair and an invalid pair; the image does
not generate a probe identity or fall back to unauthenticated health.
Mount the files read-only and rotate them before expiration using the
deployment's secret mechanism. The identity must chain to a trusted CA,
have client authentication usage, and remain unrevoked. Each health check
loads the files again, so publish a valid certificate and matching key
together before the old identity expires.
Without strict client authentication, omit these client credentials.
The bundled health command uses Go's standard HTTPS client. It cannot
negotiate SLH-DSA handshake signatures, even without client authentication.
Verify the service name and use the HTTPS service trust root (`--root`),
which may differ from the issuing CA root. If the bundled command cannot
authenticate the listener or present the required identity, replace the
probe with a compatible client that verifies the server and checks
`/health`. Test it before upgrading.

Docker auto-init requires
`DOCKER_BIGFOOT_INIT_ACME_ADDRESS` and `DOCKER_BIGFOOT_INIT_ACME_PUBLIC_URL`
along with its name and DNS names; the first is a listening address and
the second is the public ACME origin.

The CA refuses this option when an application injects `WithTLSConfig` or
when SCEP would also be served over the clear HTTP listener. The clear
HTTP CRL listener and metrics listener have separate configurations. A
reload cannot disable this option or change `acmePublicURL`; restart with
an explicitly changed configuration for those transitions. Adding or
removing an auxiliary listener also requires a restart. Reload validates
and binds all replacement sockets before switching; an error after
switching begins stops all listeners.

When Badger is the storage driver, an already running value-log compaction
can delay that coordinated stop and the return of a listener error. See the
[Badger storage shutdown limitation](BADGER_STORAGE.md).

## Request and signature deadlines

The built-in CA, administrative and standard ACME clients allow 300 seconds
per HTTP request by default, including connection setup and response body
reads. The default transport also allows up to 300 seconds for TLS
negotiation. Fingerprint bootstrap now uses this overall request budget,
including the handshake, whose former limit was 10 seconds. Use
`ca.WithTimeout` to set a shorter client limit. An earlier caller context
deadline takes precedence for operations that accept one. The generic
ACME client uses its configured timeout. A workflow can set its own limits.

On the ordinary CA and ACME HTTPS listeners the 300-second write deadline
starts after HTTP headers have been read. The managed TLS listener allows
the signature exchange up to 300 seconds after ClientHello. HTTP header,
body and idle limits remain 15 seconds. An injected TLS configuration
uses the standard server handshake policy. An auxiliary HTTP listener
serving SCEP allows 300 seconds for writes. An HTTP listener serving only
CRLs and the metrics listener keep 15-second write limits. Dedicated MTC
services retain their own limits. These deadlines do not impose a global
connection quota. Size the deployment and upstream connection limits for
concurrent slow handshakes and signing work.

The client can time out before the server finishes signing. A timeout
does not establish whether a certificate was issued or revoked. Do not
automatically repeat a mutation. Read the original [RA operation](../docs/RA_OPERATIONS.md)
or [ACME order](../docs/service-identities.md#acme-orders-and-interruption).
For an ordinary `/sign` without a recoverable receipt, preserve the request
reference and investigate the issuance record with the CA operator.
A token replay error cannot recover the certificate.

## Independent TLS 1.3 settings

The managed API and ACME listeners share one policy. The following fragment
requires mTLS with an ML-DSA-65 service key. It admits two kinds of client
key and requires ML-DSA-65 issuer signatures. Match these choices to your
actual identities, trust roots and client capabilities.

```json
{
  "tls": {
    "minVersion": 1.3,
    "maxVersion": 1.3,
    "supportedGroups": ["SecP384r1MLKEM1024"],
    "cipherSuitesTLS13": ["TLS_AES_256_GCM_SHA384"],
    "serverSignatureAlgorithms": ["ML-DSA-65"],
    "clientAuth": {
      "mode": "requireAndVerify",
      "signatureAlgorithms": ["ML-DSA-44", "SLH-DSA-SHA2-128f"],
      "certificateSignatureAlgorithms": ["ML-DSA-65"]
    },
    "sessionTickets": false
  }
}
```

To require a client certificate with **all available default algorithms**,
use just `"tls": {"clientAuth": {"mode": "requireAndVerify"}}`. This retains
the default TLS version range (1.2 to 1.3). Set `minVersion` to 1.3 to
exclude older handshakes. Each omitted list retains the implementation's
available algorithms, including conventional ones. The new lists are
allowlists. Their order does not override the TLS stack's preference order.
A peer and the local identity must have a permitted choice in common.

| Setting under `tls` | Meaning |
|---|---|
| `supportedGroups` | Key agreement. Use `X25519`, `CurveP256`, `CurveP384`, `CurveP521`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` or `MLKEM1024`. The ML-KEM groups require TLS 1.3. |
| `cipherSuitesTLS13` | TLS 1.3 record protection. Use `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` or `TLS_CHACHA20_POLY1305_SHA256`. The existing `cipherSuites` controls earlier versions. |
| `serverSignatureAlgorithms` | Permitted server CertificateVerify signatures. The key must match at startup and at negotiation. |
| `clientAuth.mode` | `none` omits the request, `verifyIfGiven` verifies any presented certificate, and `requireAndVerify` requires it and activates the strict request checks above. Omission preserves the previous mode, normally optional verification, or no request for composite authorities. |
| `clientAuth.signatureAlgorithms` | Permitted client CertificateVerify signatures, sent in extension 13. |
| `clientAuth.certificateSignatureAlgorithms` | Permitted issuer signatures for each verified client path edge up to the configured root. The root's own signature is outside this check. Send all intermediates. Extension 50 is omitted when the effective lists coincide. |
| `sessionTickets` | Set to `false` to require fresh handshakes. Enabling tickets allows resumption only where supported. A PSK handshake does not repeat CertificateVerify. The server binds explicit signature restrictions to its tickets and suppresses tickets for SLH-DSA signing keys and SLH-DSA client paths. |

All three signature lists require `minVersion: 1.3`. In a normal build,
TLS 1.3 enables these 15 post-quantum schemes by default, alongside the
conventional schemes. Process-wide cryptographic restrictions still apply.

| Names, in wire-code order | Codes |
|---|---|
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | 0x0904–0x0906 |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`, `SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f` | 0x0911–0x0916 |
| `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` | 0x0917–0x091c |

Conventional names are `ed25519`, `ecdsa_secp256r1_sha256`,
`ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`, `rsa_pss_rsae_sha256`,
`rsa_pss_rsae_sha384` and `rsa_pss_rsae_sha512`. Only the certificate list
also accepts `rsa_pkcs1_sha256`, `rsa_pkcs1_sha384` and `rsa_pkcs1_sha512`.

Pure SLH-DSA in TLS is experimental. See the [IANA assignments](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme)
and [SLH-DSA TLS draft](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/02/).
HashSLH-DSA and composite algorithms have no entry in this policy. The largest
SLH-DSA CertificateVerify body is 49,860 bytes. A peer's 32 KiB handshake
limit can reject 192f and 256f even when both sides support the signature
code. Check certificate message limits separately. Measure signing latency
and CPU demand before deployment, especially for the small-signature variants.

### Identities, migration and reload

The lists never generate or replace keys. Ordinary authorities use their
configured issuer profile for the generated HTTPS identity. Composite and
SLH-DSA authorities use a separate `serviceTLS` object with `cert` (leaf
followed by intermediate PEM certificates), `key` (matching encrypted PEM
private key) and `root` (one PEM CA certificate). Use regular files, the CA
password and a server certificate covering every configured DNS name.
The service identity may use a classical, ML-DSA or pure SLH-DSA key.
For SLH-DSA authorities the dedicated service identity is no longer offered
as an outbound webhook client certificate and its intermediates do not add
client trust. Check outbound webhook authentication before upgrading.
The new settings are unavailable for MTC authorities and injected TLS stacks.

Use exact field names. Unknown TLS fields, duplicate fields or list values,
empty lists, null policy values, incompatible versions and conflicting
authentication settings prevent startup or reload. Remove obsolete fields
before upgrade. Restart to change an explicit listener policy. For legacy
settings, a reload also refuses a lower minimum version, a higher maximum,
additional cipher suites or newly enabled renegotiation. The old listeners
remain active on these validation failures. If a renewed identity is excluded
by the server's signing policy, the renewer keeps the previous identity and
retries. Replace the incompatible files before that certificate expires.
Plan for fresh connections and review trust when changing groups or authentication.

The legacy combination `requireClientCertificate: true` and
`pqClientTLSProfile: true` retains its specific ML-DSA-87 chains, group
`SecP384r1MLKEM1024`, suite `TLS_AES_256_GCM_SHA384`, TLS 1.3 and disabled
tickets. The server can now select AES-256 when the peer also offers AES-128.
Remove `pqClientTLSProfile` before adding any independent controls.
If retained, `requireClientCertificate` must agree with the selected mode.
A generic issuer-signature allowlist does not constrain the trust anchor's
self-signature or enforce the legacy all-87 key policy.
