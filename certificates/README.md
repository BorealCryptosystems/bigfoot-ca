# Bigfoot CA server module

This module contains the `bigfoot-ca` server, its certificate authority,
provisioners, ACME and SSH services, storage drivers and MTC services. Build
the server with Go 1.27.5 from the repository root. Check the
[software build requirements](../docs/composite-profiles.md#software-build)
for Brainpool support.

```sh
cd certificates
go build -o bigfoot-ca ./cmd/bigfoot-ca
```

The portable Linux server archive contains `bigfoot-ca` and service
examples. Set up the unprivileged service account and private directories
before starting the server. On **32-bit MIPS**, add
`"badgerFileLoadingMode": "FileIO"` inside the existing `db` object of
`ca.json` before the first Badger v2 start. Preserve the actual store path.
Check `bigfoot-ca capabilities` on the target. Portable builds omit PKCS #11,
the YubiKey KMS and the four OpenSSL-backed Brainpool profiles. See the
[Linux target matrix](../INSTALL.md#portable-linux-archives).

The [root README](../README.md) describes the project and its current
qualification status. Consult the [capability matrix](../CAPABILITIES.md)
for profiles and restrictions, [SQL storage behavior](SQL.md) for PostgreSQL
and MySQL configuration, and [SECURITY.md](../SECURITY.md) for private reports.
The SQL storage guide also covers initialization of a new SQL authority.
Bigfoot CA 0.4.0 requires a fresh storage baseline. For a new local static
authority, [initialize the store](../docs/local-authority-store.md) once with
`--initialize-local-store`. Later starts verify the existing schema. Older
authority schemas are not accepted or migrated. Consult the
[HTTP client guide](../docs/HTTP_API_MIGRATION.md) for removed routes.
The [EAB administration guide](EAB_ADMIN.md) describes key creation, secret
delivery, lookup, pagination and deletion for the classical CA.
The [CAA guide](CAA.md) describes DNS authorization checks for ACME issuance.
ACME JWS request bodies are limited to 4 MiB in the standard profile;
composite deployments retain their configured JWS limit. A `newOrder`
request accepts at most 128 identifiers across classical, PQ and MTC
profiles. Exceeding either bound returns an ACME `malformed` problem. These
are Bigfoot resource limits, not RFC 8555 limits.
For `revokeCert`, the issuing account may revoke its certificate. Another
active account may revoke a DNS/IP certificate when it holds unexpired valid
authorizations for every identifier in that exact certificate; the lookup is
bounded by the 128-identifier order limit. This path applies to certificates
stored in the ACME certificate database and still requires the ACME
provisioner's revocation policy. Certificates containing other SAN forms or
a Common Name that differs from every DNS/IP SAN do not use this
name-authorization path.
Certificate-key JWS revocation remains available only for key types that the
ACME JWS layer can represent. The account authorization route applies the
same DNS/IP checks to pure and composite KEM certificates. Proof of possession
remains part of issuance.
For ACME renewal, `newOrder.replaces` uses a public ARI certificate identifier;
the predecessor and new order must share an identifier present in the issued
predecessor certificate. An active predecessor accepts one replacement order
at a time. Classic replacement orders accept at most 128 authorizations and
1 MiB of serialized
order resources; PoP replacement orders use the configured PoP order size
limit. See [SQL storage behavior](SQL.md) for the durable reservation and
offline SQL schema preparation.
The [HTTPS client certificate policy](HTTPS_CLIENT_AUTH.md) applies
to the CA-managed API and ACME listeners outside MTC mode.
The direct classical API (`/sign`, `/renew` and
`/rekey`, including composite variants) has no durable issuance intent or
operation ID for client recovery. It calls the signer before recording the
certificate. If signing or storage ends with an uncertain result, the client
must not assume rollback or blindly repeat the request. An operator must
inspect the signer and CA records; an exact certificate result may be
unrecoverable after a crash or signer timeout. For classical issuance and
revocation requiring durable observation, configure the separate
[RA operations API](../docs/RA_OPERATIONS.md) before submission. It cannot
recover requests sent to the direct API. ACME orders use a separate
durable finalization and reconciliation path described in [SQL storage
behavior](SQL.md).
HTTP logs never include a raw one-time token (`ott`). The `audit-json` and
`audit-txt` formats can record `ott_sha256` to correlate an authorized
request; ordinary formats omit that digest. Treat audit logs as protected
records because the digest can still link requests concerning one token.
The MTC implementation and its distinct trust model are described in
[mtc/README.md](mtc/README.md).

Its [Apache-2.0 license](LICENSE), retained source notices and historical
[changelog](CHANGELOG.md) preserve upstream attribution. The
[root README](../README.md) describes the origin of this fork.
