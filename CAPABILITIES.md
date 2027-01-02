# Build capabilities

`bigfoot capabilities` and `bigfoot-ca capabilities` print the same JSON capability
matrix for the running build. Each entry names an algorithm, operation,
protocol, key provider, minimum Go version, status, and refusal reason when
applicable. `goVersion` reports the compiler used to build that binary.
`available` means the operation is supported in the stated scope;
`unavailable` means it is refused; `not_verified` means that provider has no
qualifying evidence. A local signing primitive does not imply CA issuance,
ACME, SSH, or TLS support.

The additive `features` array in JSON schema 1 summarizes product paths that
cannot be inferred from algorithm rows alone. `implementation` means the code
path is present; `build` distinguishes `compiled` from `disabled` in this
binary. `availability` is `conditional` when configuration, authorization,
trust, a compatible peer or a token is needed, and `unavailable` when this
build excludes the path. `maturity` distinguishes `experimental` protocols
from stable ones. `qualification` is `not_verified` until evidence for this
exact build and provider is available; `qualifiedWith` would name an explicitly
qualified provider, never an inferred generic PKCS #11 HSM. An empty
`qualifiedWith` makes no vendor claim. The command does not open a token or
contact a service, and this summary does not authorize an operation. The
existing `entries`, their meanings and schema version remain unchanged so
schema 1 readers can ignore the new array.

## Certificate populations in a prepared X.509 registry

| Surface | Available control | Boundary |
| --- | --- | --- |
| Native JWK | Select a preconfigured group during issuance with `--population` and a signed CSR binding | The provisioner must authorize both the binding and group. A malformed or conflicting selector fails. |
| Native renewal | Keep the holder key and select an authorized signing generation by time window | Identity, usages, predecessor checks, original and current grants still apply. |
| Native rekey | Change the key and, with explicit policy, its profile and signing generation | Prove possession of the new key. A return to origin requires both decisions before signing. |
| ACME | Preserve the account and original order assignment, then check current permissions at finalization | No group extension on the wire. A replacement link grants no issuance right. |
| RA and fixed adapters | Apply the applicable default and authenticated binding within the existing adapter | No unverified group choice or issuer substitution. The RA operation identifier still governs duplicate effects. |
| Inventory and publication | Report classical, ML-DSA, SLH-DSA, composite and KEM dependencies on supported paths | A component match describes exposure. It does not prove compromise. Signing a CRL requires separate authority. |
| Administration | [HTTP, Go SDK and CLI](docs/population-administration.md) for proposals, review, application, timelines and exposure | Local grants and a super administrator for the same authority are required. |

Issuer and subject capabilities remain subject to the algorithm, provider and
build restrictions below. Enabling a population cannot add a missing adapter,
signer or algorithm. These controls do not change MTC, SSH or the deployment
topology.

## Portable Linux builds

The [seven portable archive targets](INSTALL.md#portable-linux-archives) use
`CGO_ENABLED=0`. PKCS #11 is unavailable, including software tokens accessed
through that interface. The built-in YubiKey PIV manager also requires CGO.
The OpenSSL backend is absent, so the two composite
signature profiles and two composite KEM profiles using Brainpool P256r1
or P384r1 are unavailable. Installing OpenSSL on the target cannot enable
these paths in a binary built without CGO. No weaker algorithm is substituted.

Compare `bigfoot capabilities` and `bigfoot-ca capabilities` on the actual
hosts. The portable ML-DSA-44 scenario exercised local software keys and
Badger v2, with [FileIO on 32-bit MIPS](INSTALL.md#mips-32-bit-with-badger-v2).
The reports describe build capabilities independently of that execution scope.

## Multi-instance X.509 deployment

The multi-instance scope is the step-ca topology: the same CA and fixed issuing
intermediate on every instance, synchronized configuration, and PostgreSQL or
MySQL shared through `nosql`. It does not extend the local multi-issuer registry
or its guard across processes. A SQL database for other authority data does not
make an issuer-plan deployment a shared registry. See [SQL storage behavior](certificates/SQL.md)
for the configuration and deployment boundary. Experimental MTC remains a separate
role and deployment contract.

## Interpret a local report

Run either command without arguments. Compare reports from the same source,
Go version and build options. A different CGO setting can change the result.
Neither command reads `ca.json`, contacts a CA or loads a provider module.
Use [the local configuration check](docs/signature-subjects.md) to evaluate
the configured issuer, provisioners and restrictions without starting the CA.

Each `features` item has `recognized: true` for an exact registered operation
or a named family summary. Recognition survives a disabled build. Every
item reports `activation: "unknown"`, including those with compiled code.
Use `build`, `availability` and `reason` first. An operation marked
`disabled` and `unavailable` cannot run on that build. A compiled path
remains conditional on the constraints in `conditions`. No entry certifies
an installation, operator policy, credential, peer or provider.
`minimumGo` is a per-operation compiler floor. The project requires Go
1.27.5 even where an individual algorithm row mentions an earlier version.

| Scope | Interpretation |
|---|---|
| Signature profiles | 3 ML-DSA, 24 SLH-DSA (12 Pure and 12 Hash) and 18 composite profiles. Key generation, signing and verification are distinct from issuance and holder authorization. |
| Composite profiles | `role` distinguishes issuer, subject and signature operations. A subject CSR requires the corresponding key and effective provisioner policy. A CA requires protected paired keys bound to its certificate. |
| KEM profiles | All 3 ML-KEM and 12 composite KEM profiles have separate rows for key generation, encapsulation, decapsulation and ACME PoP. These keys cannot sign. A compiled PoP path still requires authorization, a trusted account, proof and order capacity. |
| Software dependencies | Two composite signature profiles and two composite KEM profiles use Brainpool. They require CGO and OpenSSL 3, selected on Linux amd64 with CGO or explicitly with `bigfoot_openssl`. Their operations are unavailable in a portable build with `CGO_ENABLED=0`. An OpenSSL provider can still refuse a group. |
| PKCS #11 | Requires CGO without `nopkcs11`. Composite issuer support requires two keys on one KMS instance and is limited to OIDs ending in .39, .45 or .49. Even these rows remain `not_verified` until the actual provider and mechanisms are checked. |
| SSH | The two composite SSH algorithms have distinct issue, renew, rekey and revoke entries. They use the SSH naming and proof rules below. |
| MTC and LDP | Experimental paths require their own authority role, trust policy and operating state. A software signing row does not activate these services. |

### Listener choices

For the [configurable API and ACME listeners](certificates/HTTPS_CLIENT_AUTH.md#independent-tls-13-settings),
`tls.hybrid` covers `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024`. The separate `tls.group` rows cover `CurveP256`,
`CurveP384`, `CurveP521`, `X25519` and the pure `MLKEM1024` group. The three
hybrids and `MLKEM1024` require TLS 1.3. The `tls.cipherSuite13` rows
describe the three selectable TLS 1.3 suites independently of key exchange.

`tls.handshakeSignature` identifies the 22 choices for CertificateVerify.
`tls.certificateSignature` identifies the 25 choices for client certificate
signatures, including three RSA PKCS#1 options restricted to certificates.
Both lists include 3 ML-DSA and 12 Pure SLH-DSA schemes. Neither includes
HashSLH-DSA. These names describe listener configuration. Actual negotiation
also depends on the identity, trust path, peer and runtime security policy.
They do not describe the CLI's standard HTTPS transport.

## Composite SSH certificates

With Go 1.27.5, the SSH CA can issue host and user certificates whose subject
key is `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384`. The SSH CA signing key is
configured separately and may use a different algorithm. Host certificates
using either composite subject key can be renewed and rekeyed through the
existing SSH routes with an SSHPOP provisioner. Rekey retains the subject key
algorithm; a change between the two composite profiles or to a classical key
is refused. User certificates cannot use SSHPOP renewal or rekey. Composite
SSHPOP revocation is available for composite certificates on the existing SSH
revoke route, as is revocation with an authorized JWK provisioner. Classical
SSH certificates retain their existing paths.

The composite SSHPOP proof uses a private `bigfoot-ca` JWS algorithm and the
SSH composite signature format with both key components. It is bound to the
certificate subject key and the SSHPOP token claims. Generic JOSE verifiers
cannot verify it. Existing SSHPOP endpoints and request fields are retained;
older clients that do not implement this proof cannot renew or rekey a
composite SSH certificate. The subject private key is kept in one encrypted
OpenSSH key file; the CLI refuses an unencrypted composite rekey key.

`authority.sshCompositeCertificateLimitBytes` sets the maximum raw composite
SSH certificate size for issuance, renewal, and rekey. Its default is 21 KiB,
twice an observed 10,309-byte certificate signed by a composite SSH CA,
rounded up to a KiB. It is a maximum, not a routine allocation. The maximum
SSHPOP token size is derived from this certificate limit, the maximum claims
size and the composite signature bound. For a custom server limit, pass the
matching `--ssh-composite-certificate-limit` in `bigfoot ssh renew` and
`bigfoot ssh rekey` or `bigfoot ssh revoke`; an explicit zero or negative CLI limit is refused.
Renewal, rekey and revocation accept a password file to open the encrypted
subject key. If several password options are supplied, the existing priority
is `--provisioner-password-file`, then `--admin-password-file`, then
`--password-file`. During composite rekey, `--password-file` also encrypts the
replacement key; it must contain the password that opens the old key when no
higher-priority password option is supplied. For composite rekey, the CLI
validates a non-empty replacement-key password before sending the request.
When SSHPOP opens a composite subject key for renew, rekey or revoke, an
explicitly selected password file that is empty or contains only whitespace
is refused without a password prompt or SSH operation POST. The provisioner
discovery GET can precede this refusal. An unreadable higher-priority file
is also refused without trying a lower-priority file. A revoke request with
an explicit JWK token does not use SSHPOP or open the subject key.

A certificate issued under a larger limit may be refused for later renewal
if the server or client limit is subsequently reduced. The inherited HTTP
JSON reader processes the outer body before the composite token limit applies;
the token limit does not bound the reader's initial allocation.

Composite SSH rekey writes the replacement key and certificate directly. An
interruption can leave the pair incomplete; without `--out`, the old key file
is overwritten. Back up the key and certificate before rekey if their loss
would require reissuance. OpenSSH clients verifying host certificates and
OpenSSH servers verifying user certificates may need an explicit
`CASignatureAlgorithms` setting for `ssh-mldsa44-ed25519` or
`ssh-mldsa87-p384`; trusting the CA alone does not enable its signature
algorithm. Host and user key algorithm settings must also allow the matching
composite certificate profile.

## HTTP request log formats

The optional `logger.format` in `ca.json` accepts `text` (also the default
when `format` is omitted), `json`, `common`, `audit-txt`, and `audit-json`.
HTTP issuance, renewal, rekey and revocation request logs never include the
raw `ott` field. The `audit-txt` and `audit-json` formats include
`ott_sha256`, the SHA-256 digest of the OTT, when one is present. The ordinary
formats omit that digest. The audit variants otherwise use the same text and
JSON rendering as `text` and `json`.

Collectors that need to correlate requests by OTT digest must select
`audit-txt` or `audit-json`; no format supplies the raw OTT.

```json
{"logger":{"format":"audit-json"}}
```

An OTT digest is sensitive correlation data and is not an anonymization
guarantee. Select an audit format only when the service journal and any
collectors have appropriate access and retention controls. The logger writes
to stderr; the format does not create a file or set Linux file permissions.
Changing a format does not remove records already written.

## X.509 issuer profiles

The CA configuration accepts an optional `authority.x509Profile` string:

```json
{"authority":{"x509Profile":"classic"}}
```

Omitting the field or setting it to exactly `classic` retains the existing
classical issuance path.
An issuer using `classic` can sign a certificate whose subject key is ML-DSA
on Go 1.27 when the existing provisioner authorizes the request; the
certificate signature remains classical. `x509Profile` selects the issuer
algorithm, not a restriction on every subject key type. This mixed chain
does not claim a postquantum issuer signature.

On Go 1.27, `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`
select a local `softkms` root, intermediate and X.509 issuing CA. For an
explicit ML-DSA profile, the server loads an issuer signer only when it
matches the intermediate certificate,
checks CSR proof of possession and the exact parameter set before issuance,
and can present a matching ML-DSA TLS identity. JWK and ACME use the
[effective provisioner policy](docs/signature-subjects.md). Under an
ML-DSA issuer the default allows the matching ML-DSA subject profile.
JWK also has a dedicated SLH-DSA proof path. Native OIDC, Kubernetes
service account, AWS, Azure, GCP, Nebula and X5C adapters require their
own verified credentials. For these adapters a matching ML-DSA subject is
the default under an ML-DSA issuer. An explicit subject list replaces
the default and cannot enable an unsupported proof or response format.
An unregistered JWK supplied directly by a caller does not grant access.

Renewal retains the subject key. Rekey requires a distinct replacement key
of the authorized profile. Both operations require an eligible issuance
record, holder authentication, effective authorization and storage for the
replacement. Use a separate issuance for a change of profile. ACME uses a
new order. For revocation, verify the relevant credential, issuance record
and issuer. An mTLS peer must present a trusted chain. Retain the historical
issuer material and CRL service needed for earlier certificates across a
rotation. The static report does not prove that a particular rotation or
publication succeeded.
Go 1.27.5 is the minimum supported toolchain. Other KMS and CAS
providers are not qualified here for ML-DSA issuance. All 18 RFC 10073
profiles are defined for composite X.509 signing. The two Brainpool
profiles require OpenSSL 3. Both the local loader and explicit
[SoftKMS](docs/composite-signing-ca.md#choose-a-key-manager) support all
18 profiles with that backend. Each software pair uses one encrypted
composite PKCS#8 file. In managed mode both roles must belong to the same
KMS instance. Check PKCS #11 profiles and mechanisms separately. Both signatures must
verify against the configured issuer certificate at startup. The loader
checks the issuer and root validity periods and CA path length. HTTPS uses a
separate classical certificate, encrypted key and trust root. The existing
JWK provisioner, bbolt certificate database and passive revocation database
support the composite `/sign`, `/renew`, `/rekey`, `/revoke` and CRL paths.
Renewal and rekey use a signed `x5cInsecure` JWS from the old composite key.
The token carries a nonempty one-time `jti`, the old certificate subject,
issuer, the exact operation (`operation`: `renew` or `rekey`), an operation
specific audience, and explicit `iat`, `nbf`, and `exp`. Its validity interval
from `iat` to `exp` must be positive and no more than five minutes. A rekey
token must also carry `csr_sha256`: base64url without padding of the SHA-256
digest of the exact DER of the newly signed composite CSR. The CSR subject
must match the old certificate subject. A renewal token cannot authorize
rekey, and a rekey token cannot authorize renewal or a different CSR. The
rekey audience is an exact configured HTTPS hostname with `/1.0/rekey` or
`/rekey`; a bare path is refused. Renewal uses the configured renewal HTTPS
audience. Existing clients may send the compact JWS in
`Authorization: Bearer`. Large X5C chains can instead carry `token` in
the JSON body of `/renew` or `/rekey`; sending both is refused. Both
locations use the same signature, audience, operation, replay and
revocation checks. The legacy header proof remains limited to 1 MiB; a
proof in the JSON body follows the configurable lifecycle bound. The
global HTTP header limit is unchanged. JSON request bodies for composite
`/sign` default to 1 MiB. Operators can set
`authority.compositeRequestLimitBytes` in `ca.json` to a positive number
of bytes; zero and negative values are refused at startup. `null` uses the
default, as does an omitted field. This limit
does not affect classical or ML-DSA request bodies. The default covers
the Go transport-sized composite CSR after encoding; smaller operator limits
can reject larger attributes or template data. Their JSON readers require
EOF after the first object, rejecting a second value or excessive trailing
whitespace. A composite certificate DER object is limited to 261,975 bytes;
the complete emitted chain must fit in the 262,144-byte Go TLS Certificate
message envelope with empty context and extensions. LF or CRLF PEM issuer
bundles are bounded by their corresponding encoded size. The separate TLS
service files and composite CRLs retain their existing independent limits.
At startup, the configured issuer bundle must leave room for a leaf at least
as large as its direct issuer certificate; otherwise startup is refused.
A leaf enlarged by names or extensions can still exceed the chain limit
and is refused at issuance before storage. The ACME certificate-key
revocation path identifies RFC 10073 signatures independently of the
composite DER bound, including certificates issued under a larger bound.
Composite lifecycle bodies and
**all ACME JWS request bodies on a composite CA** default to 2 MiB, including
`newAccount`, `newOrder`, `finalize` and `revokeCert`. The positive
`authority.compositeLifecycleLimitBytes` value in `ca.json` changes this
limit without widening `/sign`; zero and negative values are refused.
The ACME bound applies before account authentication. It is a maximum, not
a preallocation; a small request uses memory according to its actual size.
Near-limit JWS requests can require multiple copies and CPU during decoding.
The ACME middleware requires an authority in the request context and returns
HTTP 500 before reading a JWS if it is absent. The deprecated `handler.Route`
adapter supplies this context for a concrete `*authority.Authority` and preserves
the inherited JWS behavior for a custom `HandlerOptions.CA` when no composite
profile is selected, even if it implements the composite interface. A custom
CA with a selected composite profile requires a concrete authority context and
otherwise fails before reading the body. An interrupted body read remains a server
error; only a body exceeding the configured maximum is classified `malformed`.
If lowering the setting, account for the largest accepted composite CSR or
certificate after base64url/JWS encoding. Raising the configurable JSON
limits does not raise the fixed composite DER and chain transport bounds.
Short tokens retain the old
header protocol; large tokens require a CA with JSON body token support.
The five-minute interval is enforced
without an additional expiry grace period or future-issued `iat` allowance.
The new CSR proves possession of both replacement key components. Clients that
generate composite renewal tokens must use this format; classical and ML-DSA
token formats are unchanged. Issued and stored certificates
retain their composite DER. For local ACME issuance, configure an ACME
provisioner, satisfy the challenge and submit a signed CSR under a
classical or ML-DSA account. By default a composite issuer accepts its
own composite profile. To authorize a different subject, explicitly set
[the provisioner policy](docs/signature-subjects.md). The list replaces
the defaults. ACME renewal uses a new order and revocation uses the
account key. Composite JOSE accounts and revocation by the composite
certificate key are unavailable.

For these rows, `softkms` denotes local software key storage. Provider
support for two component signers must be checked [per profile](crypto/kms/pkcs11/PQ_PROFILES.md).
Never mix local and external components or rotate one in isolation.
See [composite CA configuration](docs/composite-signing-ca.md) and
[CLI commands](cli/docs/composite.md) for service identity, proof and
provider requirements.
For the profiles it can initialize, `bigfoot ca init` requires a JWK
administrative provisioner. Add `--acme` to configure the ACME provisioner
for composite issuance at initialization.
Unknown names are refused at configuration load. There is no silent fallback
to classical issuance. An explicit empty value, `null`, a non-text value, or duplicate
`authority` or `x509Profile` fields are refused. The configuration check
also refuses any second JSON value after the first object, even if both
objects are otherwise valid. Profile values are case-sensitive; an explicit
empty value differs from an omitted field.
The configuration check
precedes key and database access and server startup. A present invalid
configuration is refused even when a linked RA token is supplied; a missing
configuration file can still select the linked RA setup. With an explicit
ML-DSA profile, linked RA configuration that selects StepCAS or another
unqualified CAS is refused at startup after retrieving the linked service
configuration, before creating the CA service or issuing a certificate. An external key
provider is not advertised for ML-DSA
unless it has been verified separately.
`ca.json` has an operational size limit of 36 MiB (37,748,736 bytes) for
`LoadConfiguration`, `Save`, and `Commit`; a larger file or serialized result
is refused with `ErrConfigurationTooLarge`. The loader reads at most one byte
past that limit and validates the profile and configuration from the same file
snapshot. `Save` and `Commit` refuse an oversized result before changing the
destination. For migration, measure and back up an existing configuration,
compact only verified redundant content, then test load, startup, and rewrite
on a copy. If the necessary configuration still exceeds 36 MiB, keep the
previous version until its capacity need is addressed. A file at or below the
limit can load yet fail `Commit` if initialization and JSON formatting make
its serialized form larger than 36 MiB; the original file remains intact.
The limit bounds file
input and output, but an in-memory configuration can consume more memory while
JSON is encoded, and direct file writes are not atomic. Errors for unknown
profiles and key algorithms do not repeat the supplied value.

The Go 1.27 build can generate local ML-DSA keys and use the signing and
verification primitives. This
includes the `crypto` module's CSR, certificate-chain and CRL encoding paths
for ML-DSA-44, ML-DSA-65 and ML-DSA-87. The private-key PEM/PKCS#8 export of
a generated or `both` key uses the 32-byte `seed` representation recommended
by RFC 9881. Import accepts the `seed`, `expandedKey`, and `both`
representations for all three parameter sets, including encrypted PKCS#8 PEM.
An imported `expandedKey` remains an expanded key on export because its seed
cannot be recovered. Import checks that the two parts of `both` agree, that an
optional public key matches the private key, and that an expanded key can sign
a message verified by its derived public key. For expanded keys it also checks
the encoded secret coefficient ranges, canonical re-encoding, and the `tr`
hash of the derived public key. It independently recomputes `A*s1+s2` from
`rho`, then compares its `t0` and `t1` coefficients with the private and
public key encodings. An inconsistent expanded key is refused at import.
Every signature from an expanded key is also verified against its public key
before it is returned; an invalid signature is refused. CIRCL signing for an
expanded key is deterministic and ignores the random reader. Expanded keys
currently refuse nonempty ML-DSA signing contexts. An expanded or `both` PKCS#8
input over 8192 bytes is refused. A caller loading a key for an existing
certificate can use `kms.CreateSignerForPublicKey` with the certificate's
public key; it refuses a missing expected key or a mismatch before returning
the signer. For ML-DSA it also requires `softkms` and verifies a fresh challenge
signature before returning the signer. The CA issuer loading path uses this
binding operation for both ML-DSA and classical issuers. A mismatched
classical issuer key fails at startup, whereas the inherited loading path
could reach issuance before detecting the mismatch. The underlying
`softkms.CreateSigner` alone does not perform the binding. The
PKCS#8 algorithm OID determines which ML-DSA parameter set expands the seed.
On Go 1.27, `softkms` can create, save and reopen local keys for all three
ML-DSA parameter sets and import all three PKCS#8 representations. Other KMS
providers remain unverified for ML-DSA. AWS KMS and Cloud KMS key creation
refuse ML-DSA before an SDK call, and `CreateSignerForPublicKey` refuses a
non-software manager for an expected ML-DSA key. Direct provider `CreateSigner`
is not a qualified ML-DSA path. The verified challenge adds one local signature
and verification when loading an ML-DSA signer.

Before updating an existing classical CA, back up its intermediate certificate,
matching private key and configuration under the usual key access controls.
Compare the public key exported from the top-level `key` path in `ca.json`
with the public key in its top-level `crt` path. For local PEM files, the following
commands print SHA-256 hashes of the same DER SubjectPublicKeyInfo form; the
two hashes must match:

```sh
openssl x509 -in certs/intermediate_ca.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
openssl pkey -in secrets/intermediate_ca_key -pubout -outform DER | openssl dgst -sha256
```

An encrypted key may prompt for its password. For an external key provider,
use that provider's public-key export and compare the same encoded public key.
If startup refuses a mismatch, restore the certificate and its matching key
from the verified backup before restarting; no certificate database migration
is performed by this check.
The software KMS diagnostic
for a failed local key read or decryption can include the key file path, as in
the inherited Step-CA behavior; avoid placing secrets in that path. The
encrypted PEM container does
not provide authenticated encryption of the key file. For DER-encoded CRLs,
`x509util.ParseRevocationList` accepts one complete CRL and rejects trailing
bytes. A direct call to Go's `x509.ParseRevocationList` does not provide that
trailing-byte check. Parsing alone does not verify the CRL signature;
callers must verify it against the expected issuer and bound the input size at
their trust boundary. CA issuance and TLS identity have been exercised with a
real Go 1.27 server and client and OpenSSL 3.5.5; this does not establish
general relying-party interoperability or an approved FIPS implementation.
ACME issuance is available on a standalone software CA with a configured
ACME provisioner, HTTP-01 challenge, local database and an authorized
subject profile. Both ES256 and RFC 9964 ML-DSA-44/65/87 account signatures
are supported; the account algorithm is independent of the issuer and CSR
algorithm. At finalization, the account key must differ from the CSR's
certificate key for classical and ML-DSA profiles. Account creation and
rollover do not search previously issued certificates, so they cannot
guarantee that a holder never reuses a certificate key as an account key. The
`key-change` URL advertised by the ACME directory supports account key
rollover authenticated by the old and new keys on the supported bbolt,
Badger v1/v2, PostgreSQL and MySQL stores through `nosql`. Stores without the
required transactional capability refuse key change. A key already held by
another account receives HTTP 409 and that account's `Location` if known;
an inactive account or a stale old key receives HTTP 401. A CSR outside the
allowed subject profiles receives HTTP 400 with the ACME `badCSR` problem.
The order stays `ready` so the client can submit a corrected CSR to the
same finalization URL while the order remains valid. Use the directory's
`keyChange` URL on the same 0.4.0 authority. The client API returns a newly generated private
account key even if a rollover response is uncertain, so callers must retain
it until they know which key the server accepts.
`NewACMEClientWithAccountKey` accepts only a `newAccount` response with HTTP
200 or 201 and a nonempty `Location`; `NewACMEClient` uses
the same check. A caller that relied on an incomplete account response must
correct its ACME server or handle the returned error. On the supported stores,
the rollover writes the account and both key indexes in one database
transaction. An error during commit can leave the client uncertain whether
the old or new key is active; it must not infer the state from the HTTP error.
The transaction prevents a new rollover from leaving one of its key indexes
orphaned between separate writes. An existing database may still contain
inconsistent account indexes; an empty index blocks account creation and
rollover until it is diagnosed. Preserve a backup before diagnosing or
repairing such a database. There is no automated server repair. Embedded stores
require one process. Shared PostgreSQL/MySQL stores follow the fixed-issuer
multi-instance deployment boundary described above. For a
durable account, persist the existing account URL and both private keys in
approved secret storage before calling `RotateAccountKeyWithKey`. On an uncertain response,
use `OpenACMEClientWithAccountKey` against that URL with each key to identify
the active one without creating a new account. The supplied key remains
owned by the caller and must not be mutated while a client uses it. The
convenience `RotateAccountKey(algorithm)` generates its key inside the
request; a process crash before it returns can lose that key. The decoded inner
key-change JWS is limited to 128 KiB; oversized requests are refused before
its additional parsing. The inherited ACME middleware still reads the outer
HTTP body in full before this check. SSH issuance remains
unavailable for ML-DSA. The `x509.issue`, `acme.issue`,
`x509.renew`, `x509.rekey` and `x509.revoke` matrix entries describe the
software CA paths with the provisioner restrictions described above.
Other databases, CAS providers or protocols require separate verification.
Inspect the JSON matrix for the exact status of each combination.

## ML-DSA command-line workflows

With Go 1.27, `bigfoot ca init --x509-profile=ML-DSA-44`, `ML-DSA-65`, or
`ML-DSA-87` selects the X.509 profile for a standalone software CA. The
existing `--profile` flag selects a CLI context and does not select an X.509
algorithm. Omitting `--x509-profile` keeps the classical default. The standalone software path
requires a local database and a JWK or ACME provisioner. For token-backed
issuance, check the [provider requirements](crypto/kms/pkcs11/PQ_PROFILES.md)
separately. For independently generated root and intermediate profiles,
see [hierarchy configuration](docs/composite-signing-ca.md). A
pre-existing root supplied by `--root` and `--key` must be a matching,
self-signed CA of the selected ML-DSA set; `--key-password-file` decrypts its
key. An imported ML-DSA root is refused when `--x509-profile` is omitted,
set to `classic`, or names another parameter set. These inputs are checked
before generating the intermediate or writing
the new PKI. The provisioner's JWK key is separate from the X.509 issuer
keys and is not claimed to be ML-DSA.

`bigfoot certificate create --csr --kty=ML-DSA-44` (or 65/87) creates a local
key and CSR. `--key` can import a PEM key instead; `bigfoot crypto key public`,
`sign`, `verify`, `fingerprint`, and `format` accept the RFC 9881 PKCS#8
`seed`, `expandedKey`, and `both` forms for all three sets. DER/PEM conversion
preserves an expanded-only key as expanded-only. `bigfoot ca certificate` creates
and requests an end-entity certificate; `bigfoot ca sign` submits an existing CSR. The CA still
resolves the active authenticated provisioner before calling the authority,
which enforces CSR proof of possession and refuses unsupported provisioner types.
For ACME, initialize with `bigfoot ca init --x509-profile=ML-DSA-44 --acme`
(or 65/87), then request a certificate with `bigfoot ca certificate localhost
leaf.crt leaf.key --kty=ML-DSA-44
--acme=https://localhost:9443/acme/acme/directory --root=root_ca.crt
--standalone --acme-account-algorithm=ML-DSA-44`. The account algorithm
defaults to ES256. On Go 1.27 it can also be ML-DSA-44/65/87.
Use `--acme-account-file` and `--acme-account-password-file` to retain
an encrypted account. The ACME client API supports key rollover. ML-DSA SSH
and the separate `bigfoot crypto key` JWK conversion command are unsupported.

`bigfoot certificate inspect --format=json` reports the subject key algorithm
in `subject_key_info.key_algorithm` and the issuer's certificate signature
algorithm in `signature_algorithm`. For a CSR, the corresponding fields are
`PublicKeyAlgorithm` and `SignatureAlgorithm`. The two can differ. Inspection
parses a certificate but does not establish trust. Use `bigfoot certificate
verify --roots=<root>` for chain validation. For revocation checks, enable
CRL generation in the CA configuration, then add `--verify-crl`,
`--issuing-ca=<issuer>` and `--crl-endpoint=<url>` or use a certificate's
distribution point. ML-DSA verification binds the certificate and CRL to the
selected issuer, verifies their signatures, and refuses `--insecure` in CRL
mode. This also applies to a classical subject signed by an ML-DSA issuer.
Without an available CRL, verification fails.

`bigfoot ca renew` retains the ML-DSA leaf key and parameter set. `bigfoot ca
rekey` creates a different key of the leaf's set when `--kty` is omitted;
an explicit incompatible type or set is refused. Explicit `--curve` and
`--size` options are also refused for ML-DSA rekey. ML-DSA rekey refuses
`--daemon` because the inherited daemon loop performs renewal rather than a
key change. Both commands validate the returned ML-DSA certificate and chain
against the configured root before changing outputs. The CLI validates both
destinations and takes operating-system locks beside them before writing.
Existing files are written in place, preserving their mode and owner; new
files are created exclusively with mode `0600` on Unix. On Windows, new files
use native filesystem permissions; the CLI does not manage Windows ACLs.
The ML-DSA path creates no temporary certificate or private-key backup on
either platform. Lock files remain after the operation, but their locks are
released when the process exits. These locks coordinate participating writers;
another writer can ignore them, and a concurrent reader can see a truncated
file while it is being written.

An error or interruption during renewal or rekey can leave a certificate
partially written, a new destination absent, or a certificate and key from
different generations. The pair is not an atomic transaction, and recovery
after sudden power loss has not been qualified. Stop consumers and writers of
the pair. Inspect the current certificate and key, including their public-key
fingerprints with `bigfoot crypto key fingerprint`, and verify the chain before
resuming. If the pair is incomplete or mismatched, restore a coherent external
backup or reissue it; no rekey backup is created by the CLI. A reported write
error can occur after an earlier output was already replaced, so inspect both
outputs even when the command fails. External KMS paths have not been
qualified for these CLI workflows.

To build this four-module fork, install Go 1.27.5 and resolve the local
module graph as described in the [contribution guide](CONTRIBUTING.md). Build the
server from `certificates` and the client from `cli`. For tests, run
`go test ./capability ./mldsa` from `crypto`, the configuration and authority
tests from `certificates`. The [CI workflow](.github/workflows/build.yml)
builds both binaries and runs the real binary integration suite through:

```sh
go run ./ci/matrix.go ./ci/regressions.go --mode modfile --profile pqc --go-version 1.27.5 --out /absolute/output-directory
```

The output directory must be outside the candidate source tree. The workflow
sets its network and module environment explicitly; run the same configuration
when reproducing CI results.
The real CA integration test uses CA and CLI binaries, a local loopback port,
and `softkms`; the Linux test also uses OpenSSL. It verifies issuer binding,
TLS 1.3, HTTP issuance refusals and a signed CRL for all three parameter sets.
The real CA test also inspects the certificate and CRL DER algorithm identifiers,
absent parameters, key and signature sizes, extensions, trust rejection, and
tampered CRL refusal. It exercises mTLS renewal, rekey and revocation,
incompatible-key refusal, duplicate revocation and CRL persistence after a
restart. The Linux restart uses the configured Badger v2 database with a clean
stop. The Windows restart test uses bbolt because forcibly terminating the
default Badger v2 process can require value-log truncation before reopening;
that forced-stop case is not claimed as recovered.

The capability error reports a stable reason to Go callers and HTTP 422 when
rendered by the existing HTTP error handler. Successful ML-DSA `/renew` and
`/rekey` return HTTP 201 with a new certificate. An invalid CSR on `/sign` or
`/rekey` returns HTTP 400. An incompatible rekey key is refused with HTTP 4xx
in the real CA tests; its exact status and the status for an incompatible
presented certificate are inferred from code, not pinned by HTTP assertions.
An absent issuance record produces a profile refusal whose 422 status is
verified at the authority boundary, without an HTTP route test for that case;
an unavailable register or CAS
produces an error without a new certificate. Unsupported provisioners are
refused before signing.
The CA profile is
selected in `ca.json`, not by an individual HTTP request. The server refuses
a CSR outside the active subject policy or with invalid proof of possession.
The issuer profile remains fixed even when the authorized subject differs.

The server validates the new ML-DSA certificate's parameter set, key, issuer
signature, current validity, a lifetime equal to the previous certificate's,
retained subject attributes (subject, usages, SAN and policies), and signed
extensions before storage or delivery. Subject key identifier and authority
key identifier are
excluded from the extension comparison because they can change with the
replacement key and issuer. Signing
and database storage are separate operations: a storage failure can leave a
signed certificate inside a CAS provider that was not delivered. Revocation
storage precedes CRL regeneration; a CRL failure leaves the revocation active
and requires CRL regeneration after the fault is resolved. Once storage is
healthy, a server restart regenerates the CRL from the persisted revocations;
the configured periodic CRL update also retries. Repeating the same revoke
request does not regenerate a failed CRL. Neither sequence is
an atomic transaction across the CAS and database. A revoked certificate cannot
be renewed by the implemented path.

## SLH-DSA X.509 capability

The capability matrix lists all 24 RFC 9909 Pure and Hash profiles. Local
key generation, signing, verification and X.509 issue/renew/rekey/revoke
are `available` with Go 1.27.5. `softkms` in these rows names
the local encrypted-key mode; it is not a claim about an external KMS.
External KMS X.509 issuance rows are `not_verified`. A capable provider can
still be selected through the existing signer interface when the CA binds
its public key to the configured issuer certificate and verifies the
signature; the matrix does not certify that provider.

The 12 SLH-DSA parameter sets each support Pure and Hash signing in X.509.
ACME uses an encrypted local subject key and a separate account key.
The issuer profile and mode must match by default. An explicit
[subject policy](docs/signature-subjects.md) can allow other profiles.
SLH account signatures and SSH
certificates with SLH subject keys remain unavailable. X5C authentication
by an SLH key for the existing SSHSign route is a different operation.

For `tls.identity`, both commands report the CA-managed API and ACME
listeners. The twelve pure SLH-DSA variants are available for TLS 1.3
with local keys on Go 1.27.5. HashSLH-DSA remains unavailable in TLS.
This experimental support requires a compatible peer, an appropriate
identity and a valid trust path. It does not extend to the CLI's standard
Go HTTPS client, MTC authorities or injected TLS stacks. See the
[listener settings](certificates/HTTPS_CLIENT_AUTH.md#independent-tls-13-settings).

A classical or ML-DSA CA can issue a certificate with an SLH subject key
through the existing CA routes. Its configured issuer profile, provisioner
authorization and service TLS identity remain in force. A CA configured
with an SLH issuer uses the same X.509 routes and the 24-profile JWS table
for renew/rekey and X5C authorization. The exact names, protected header,
configuration limits, CLI commands and unqualified modes are documented in
[SLH-DSA commands](cli/docs/slh-dsa.md).
Rekey from an SLH subject key to an Ed25519, ECDSA, RSA or supported
ML-DSA subject key retains the configured CA issuer. The old SLH key signs
the proof and the replacement CSR signs with its new key; both bindings
are checked before the certificate and encrypted replacement key are
written. This is a subject-key change, not a CA issuer rotation.
