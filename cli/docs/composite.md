# Composite X.509 commands

Bigfoot CA 0.4.0 recognizes all 18 [RFC 10073 profiles](../../crypto/composite/README.md).
Check `bigfoot capabilities` on the target build. The two Brainpool profiles
require the [OpenSSL software backend](../../docs/composite-profiles.md#software-build).
A missing component or invalid signature is an error. There is no fallback
to a single signature.

Use `--x509-profile` to select the authority's single active issuer and
`--kty` to select the subject key. The two can differ. For example, a
composite CA may issue a certificate for a classical subject key when the
[provisioner policy](../../docs/composite-profiles.md#provisioner-configuration)
allows it. The policy lists subject profiles and replaces the defaults.
Without a list, a composite CA accepts only its own signature subject
profile and a non-composite CA does not issue composite subjects.
A CSR must still prove possession of its own subject key.

## Initialize and issue

`bigfoot ca init --x509-profile=id-MLDSA44-Ed25519-SHA512` creates a composite
root and intermediate in standalone local mode. Supply the name, DNS,
provisioner, password and distinct API and ACME listener addresses, plus
the public HTTPS origin for ACME. See the [initialization example](../../docs/composite-signing-ca.md#create-a-software-ca).
Omitting `--kms` selects the local file loader. Add `--kms=softkms` at
initialization to generate managed software pairs instead. Choose two
composite profiles if selecting the root independently. SoftKMS rejects
root imports and separate key URIs. Keep its generated pair reference and
manager selection together. See [storage modes and restrictions](../../docs/composite-signing-ca.md#choose-a-key-manager).
In both software modes the root and intermediate keys are stored as
one encrypted PKCS#8 file per CA identity. The service has a separate
classical TLS identity in `certs/service_tls.crt`; the composite signing root
is `certs/root_ca.crt`. Keep the password file under the operator's control.

Before serving requests, configure the provisioner policy and
[initialize the store](../../docs/local-authority-store.md). Use
`--initialize-local-store` only on the first start of a new local static
authority. PostgreSQL and MySQL require [offline preparation](../../certificates/SQL.md).

For online JWK issuance, create an OTT with `bigfoot ca token`, then issue with
`bigfoot ca certificate --token=<OTT> --kty=id-MLDSA44-Ed25519-SHA512
--password-file=<file> <subject> <certificate.pem> <key.pem>`.
`--ca-url` selects the CA when it is not in the current context. `--root`
selects the trusted *service TLS* root; when the current Bigfoot path contains
`certs/service_tls.crt`, the CLI selects it automatically. `--ca-root` selects
the trusted *certificate signing* root; its default is the root in the current
Bigfoot path. These roots serve different trust decisions.

`bigfoot certificate create --csr --kty=id-MLDSA44-Ed25519-SHA512
--password-file=<file> <subject> <request.csr> <key.pem>` creates a signed
composite CSR and an encrypted local key. `bigfoot certificate inspect` reports
the subject key algorithm and signature algorithm separately for composite
certificates. `bigfoot certificate verify --roots=<root.pem> <certificate.pem>`
validates the composite chain offline. Add `--host=<name>` when checking a
server name. For a complete direct CRL of the leaf, use
`--verify-crl --crl-file=<crl.der>` or the existing CRL endpoint option. A
successful check without `--verify-crl` does not establish revocation status.

## Enroll through ACME

Use `bigfoot ca certificate --acme` to generate the subject key or
`bigfoot ca sign --acme` with an existing signed CSR. Select a provisioner
that allows the subject profile. Keep the encrypted account and the
order file in a private directory. The [complete examples](../../docs/composite-signing-ca.md#request-a-certificate)
show the directory URL, HTTP challenge webroot, account password,
order file and both trust roots. Use a new authorized order for ACME
renewal. A composite subject key cannot serve as a revocation JWK.

## Renew, rekey and revoke

`bigfoot ca renew --password-file=<file> <certificate.pem> <key.pem>` renews with
the existing composite key. `bigfoot ca rekey --password-file=<file>
<certificate.pem> <key.pem>` creates a new key of the same composite profile.
Renewal writes to the original certificate path unless `--out` is set.
Rekey uses `--out-cert` and `--out-key` or appends
`.new` to both input paths. It replaces both components and requires two
distinct, unused paths even with `--force`. The CLI saves and reopens the new
encrypted key before sending the request. Both commands check the response
against the signing root before installing the certificate.
They use a signed X5C JOSE proof over HTTPS, with the separate service TLS
root. Short proofs use the existing `Authorization: Bearer` header; larger
proofs use the `token` field in the JSON body. A CA version with this body
transport is required for large proofs. No composite mTLS identity is required.
The CA's HTTP logs omit the raw one-time token. The `audit-json` and
`audit-txt` formats can record its SHA-256 digest as `ott_sha256`.
Protect those logs because the digest can link requests. Ordinary `text`
and `json` logs also omit the digest.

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
normally moves a proof above 512 KiB into the JSON body.

The protected `x5cInsecure` header carries the old chain. Its presence alone
does not establish trust. The CA verifies the signed proof, the issuer and
the active provisioner policy, and records use of the token ID. Rekey also
binds the replacement CSR. For a composite subject under a non-composite
issuer, the CLI selects the proof handler with `Bigfoot-Proof: composite-x5c`.
The CA checks the locally registered leaf. See the
[proof format and recovery steps](../../docs/composite-signing-ca.md#request-a-certificate).

`bigfoot ca revoke --token=<revocation-OTT> <serial>` uses the CA's token
authorization. With `--offline --ca-config=<ca.json>`, issuance, renewal,
rekey and revocation use the local authority and its configured provisioner.
Supply the provisioner and password flags required by that configuration.

These holder operations require a local encrypted key file. They do not
enable composite mTLS. Use `ca renew --daemon --password-file=...` with
the certificate and key paths to renew a composite subject in place.
Choose either `--renew-period` or `--expires-in`, shorter than the leaf
validity, or keep the default schedule. The CLI locks the output, checks
that the original chain has not changed, replaces the certificate with a
verified, synced file in the same directory and runs the requested reload.
The replacement belongs to the CLI user with owner-only access on Unix.
Check service access before enabling automatic renewal. The loop stops on
an uncertain renewal, installation or reload. Inspect the installed chain
and CA records before retrying. Automated composite rekey is refused before
signing because a key and certificate cannot be replaced as one file.
The CA's independent
[issuer key configuration](../../docs/composite-signing-ca.md#create-a-software-ca)
also describes the supported single-instance PKCS #11 option.

A lost response can mean issuance succeeded. Do not repeat an uncertain
request. Retain the original pair and new encrypted key. If installation
of a verified replacement certificate fails, the CLI tries to save the
public chain as `.bigfoot-rekey-*.crt` beside the new key and reports the
path on success. Check the outcome with the operator and verify the new
pair before switching identities.
