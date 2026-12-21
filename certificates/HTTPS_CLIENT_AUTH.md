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
describes the API URL in `defaults.json`. Existing `ca.json` and Helm values
need the two new ACME fields before this version starts. Helm deployments
must expose the ACME service port and route ACME paths to it.

Set `"requireClientCertificate": true` in `ca.json` to require mutual TLS
on both HTTPS listeners of a classical CA. The default is `false`. The option is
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
Without strict client authentication, the existing health command works
without these variables. Docker auto-init now requires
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

The separate `pqClientTLSProfile` option requires this mTLS option and a
classical CA. It limits both listeners to TLS 1.3, the
`SecP384r1MLKEM1024` group, `TLS_AES_256_GCM_SHA384` and ML-DSA-87
certificate chains. It disables session tickets and refuses resumed
connections. Go 1.27 chooses AES-128 when a client offers it, so clients
for this profile must offer AES-256 without AES-128 or ChaCha20. The
handshake signature scheme follows from the ML-DSA-87 keys and Go TLS
implementation; it is not exposed as a public `ConnectionState` field.
