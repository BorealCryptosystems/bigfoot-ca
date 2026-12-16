# Composite X.509 commands

The fork supports these RFC 10073 signing profiles with Go 1.27.4 or a newer
qualified toolchain:

| Profile | `--x509-profile` and `--kty` value |
| --- | --- |
| ML-DSA-44 with Ed25519 | `id-MLDSA44-Ed25519-SHA512` |
| ML-DSA-65 with ECDSA P-256 | `id-MLDSA65-ECDSA-P256-SHA512` |
| ML-DSA-87 with ECDSA P-384 | `id-MLDSA87-ECDSA-P384-SHA512` |

Both signature components are required. The CLI does not fall back to a
classical or ML-DSA-only certificate. Go 1.26 retains the classical commands
and refuses composite operations with the diagnostic
`capability unavailable: ML-DSA requires Go 1.27`.
RFC 10073 OIDs outside the three supported profiles are refused. A
composite signature OID on a classical subject key, including in a CSR,
is refused before classical inspection or renewal.

## Initialize and issue

`bigfoot ca init --x509-profile=id-MLDSA44-Ed25519-SHA512` creates a composite
root and intermediate in standalone local mode. Supply the usual name, DNS,
address, provisioner and password options. The two signing keys are stored as
one encrypted PKCS#8 file per CA identity. The service has a separate
classical TLS identity in `certs/service_tls.crt`; the composite signing root
is `certs/root_ca.crt`. Keep the password file under the operator's control.

For an online CA, create an OTT with `bigfoot ca token`, then issue with
`bigfoot ca certificate --token=<OTT> --kty=id-MLDSA44-Ed25519-SHA512
--password-file=<file> <subject> <certificate.pem> <key.pem>`.
`--ca-url` selects the CA when it is not in the current context. `--root`
selects the trusted *service TLS* root; when the current Step path contains
`certs/service_tls.crt`, the CLI selects it automatically. `--ca-root` selects
the trusted *composite signing* root; its default is the root in the current
Step path. These roots serve different trust decisions.

`bigfoot certificate create --csr --kty=id-MLDSA44-Ed25519-SHA512
--password-file=<file> <subject> <request.csr> <key.pem>` creates a signed
composite CSR and an encrypted local key. `bigfoot certificate inspect` reports
the subject key algorithm and signature algorithm separately for composite
certificates. `bigfoot certificate verify --roots=<root.pem> <certificate.pem>`
validates the composite chain offline. Add `--host=<name>` when checking a
server name. For a complete direct CRL of the leaf, use
`--verify-crl --crl-file=<crl.der>` or the existing CRL endpoint option. A
successful check without `--verify-crl` does not establish revocation status.

## Renew, rekey and revoke

`bigfoot ca renew --password-file=<file> <certificate.pem> <key.pem>` renews with
the existing composite key. `bigfoot ca rekey --password-file=<file>
<certificate.pem> <key.pem>` creates a new key of the same composite profile.
For each command, `--out` or `--out-cert` and `--out-key` select separate output
paths, and `--force` accepts an overwrite without a prompt. Both commands
validate the CA response against the composite signing root before writing.
They use a signed X5C JOSE proof over HTTPS, with the separate service TLS
root. Short proofs use the existing `Authorization: Bearer` header; larger
proofs use the `token` field in the JSON body. A CA version with this body
transport is required for large proofs. No composite mTLS identity is required.
If the CA operator selects `audit-json` or `audit-txt`, the full token is
included in that protected audit stream. A chain near the Go transport limit
can make one token several hundred KiB; plan access controls and retention for that
stream. Ordinary `text` and `json` logs omit the OTT.

The CLI accepts at most 2 MiB of one local certificate/CSR input or CA
response by default. This covers the chain bounded by Go's 256 KiB TLS
Certificate message and its PEM/JSON encodings. This is a
maximum, not an allocation made for each command. Set the global
`--composite-max-bytes=<bytes>` option before the command, or set
`BIGFOOT_COMPOSITE_MAX_BYTES`, to select another positive total limit.
To classify the first PEM object, local inspection and lifecycle commands
may read up to 360,276 bytes even when the selected maximum is smaller; a
composite input above that maximum is then refused. This probe is not a
360,276-byte preallocation on every command. This probe covers LF and CRLF
PEM line endings.
Leading UTF-8, UTF-16 or UTF-32 byte-order marks are ignored when selecting
the composite path, as in the inherited file reader. PEM content is not
transcoded from UTF-16 or UTF-32.
Each composite DER object is limited to 261,975 bytes. A complete chain of
at most 33 certificates must also fit in Go's 262,144-byte TLS Certificate
message with empty context and certificate extensions. This transport bound
does not enable composite TLS. `certificate inspect`
and `certificate verify` apply this total bound to composite PEM input;
larger classical files continue through the existing classical reader.
The CA refuses an issuer bundle at startup if it cannot fit an additional
leaf the size of its direct issuer. A larger leaf with many names or
extensions can still be refused when issued, before database storage.
CRLs are not TLS Certificate messages. Direct CRL verification keeps its
separate 36 MiB DER ceiling; an explicitly smaller
`--composite-max-bytes` lowers that ceiling for the CLI command.
On the CA,
`authority.compositeLifecycleLimitBytes` controls renewal/rekey JSON bodies
and all ACME JWS bodies when this CA serves a composite profile. It defaults
to 2 MiB, applies to ACME before account authentication, and is configurable
in bytes. It does not widen the `/sign` request default. The maximum is not
preallocated; a request near it may require multiple memory copies and CPU.
The `/sign` JSON body defaults to 1 MiB and is separately configurable via
`authority.compositeRequestLimitBytes`. A compact renewal proof in the
Authorization header is limited to 1 MiB; a body proof follows the separate
configurable lifecycle limit. Go's default
HTTP request-header limit is 1 MiB for all headers combined, so the CLI
normally moves a proof above 512 KiB into the JSON body. Existing ACME
accounts already identify themselves by `kid`; renewal keeps the signed
`x5cInsecure` proof and does not require a certificate database lookup.
ACME certificate-key revocation recognizes older RFC 10073 certificates
by their signature OID even when they exceed the current DER limit; that
revocation path remains unavailable for composite keys.

Before updating from a version with larger defaults, measure your largest
composite CSR, certificate and issuer chain. Reduce nonessential names or
extensions if a certificate or complete chain exceeds the Go transport
bound; raising the JSON or CLI setting cannot make that chain admissible.
Keep the previous version for certificates that cannot be reissued within
this bound. These changes do not alter the independent 36 MiB `ca.json`
configuration-file limit or the classical CA paths.
The ACME route requires an authority in its request context and returns HTTP
500 before reading a JWS when it is absent. The deprecated `handler.Route`
adapter provides that context for a concrete `*authority.Authority` in
`HandlerOptions.CA` and preserves the inherited custom classical CA behavior
when no composite profile is selected, even if it implements the composite
interface. A custom CA with a selected composite profile and no concrete
authority context is refused before reading the body.
An interrupted body read is a server error; an over-limit body is `malformed`.

`bigfoot ca revoke --token=<revocation-OTT> <serial>` uses the CA's token
authorization. With `--offline --ca-config=<ca.json>`, issuance, renewal,
rekey and revocation use the local authority and its configured provisioner.
Supply the provisioner and password flags required by that configuration.

These composite commands currently require one local encrypted key file.
External KMS, linked RA, SSH, Helm, daemon renewal/rekey and composite
mTLS are not qualified in this CLI path and are refused. The standalone CA
can accept ACME orders with a composite CSR when initialized with `--acme`;
use an ACME client capable of sending that CSR. The `bigfoot ca certificate --acme`
composite client path remains unavailable. The classic commands
retain their existing behavior. If a previous script used `--root` as the
signing root, update it to use `--root` for service TLS and `--ca-root` for
composite signing. A pre-composite `step` binary cannot parse these RFC 10073
certificates through its standard X.509 path.

Key and certificate output uses the direct file writes of the Step commands.
An interruption between writes can leave a rekeyed pair incomplete; inspect
and verify both files before using them. The CLI creates no persistent backup
or secret copy for this operation.
