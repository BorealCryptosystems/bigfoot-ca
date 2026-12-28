# SLH-DSA X.509 commands

The CA and `bigfoot` support the 24 RFC 9909 certificate, CSR and CRL signing
profiles below. Pure and Hash are distinct algorithms; the profile name is
case sensitive. The integrated source tree requires Go 1.27.5, the
reference toolchain. Composite chains retain their separate,
homogeneous RFC 10073 profile contract.

| Parameter set | Pure `--x509-profile` / `--kty` | Hash `--x509-profile` / `--kty` |
| --- | --- | --- |
| SHA2-128s | `SLH-DSA-SHA2-128s` | `HashSLH-DSA-SHA2-128s` |
| SHA2-128f | `SLH-DSA-SHA2-128f` | `HashSLH-DSA-SHA2-128f` |
| SHA2-192s | `SLH-DSA-SHA2-192s` | `HashSLH-DSA-SHA2-192s` |
| SHA2-192f | `SLH-DSA-SHA2-192f` | `HashSLH-DSA-SHA2-192f` |
| SHA2-256s | `SLH-DSA-SHA2-256s` | `HashSLH-DSA-SHA2-256s` |
| SHA2-256f | `SLH-DSA-SHA2-256f` | `HashSLH-DSA-SHA2-256f` |
| SHAKE-128s | `SLH-DSA-SHAKE-128s` | `HashSLH-DSA-SHAKE-128s` |
| SHAKE-128f | `SLH-DSA-SHAKE-128f` | `HashSLH-DSA-SHAKE-128f` |
| SHAKE-192s | `SLH-DSA-SHAKE-192s` | `HashSLH-DSA-SHAKE-192s` |
| SHAKE-192f | `SLH-DSA-SHAKE-192f` | `HashSLH-DSA-SHAKE-192f` |
| SHAKE-256s | `SLH-DSA-SHAKE-256s` | `HashSLH-DSA-SHAKE-256s` |
| SHAKE-256f | `SLH-DSA-SHAKE-256f` | `HashSLH-DSA-SHAKE-256f` |

The compact JWS proof used for renew, rekey, and X5C authorization binds
`alg` to the old certificate's **subject SPKI**. The certificate's signing
algorithm is checked separately against its issuer, so a classical or
ML-DSA CA can issue a certificate for an SLH subject key. The two short
Pure names below follow the November 2026 Internet-Draft; the other 22
names are private URI identifiers. They do not cause HTTP requests or
assert registration with IANA.

| Pure profile | Exact Pure JWS `alg` | Exact Hash JWS `alg` |
| --- | --- | --- |
| SHA2-128s | `SLH-DSA-SHA2-128s` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHA2-128s` |
| SHA2-128f | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHA2-128f` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHA2-128f` |
| SHA2-192s | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHA2-192s` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHA2-192s` |
| SHA2-192f | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHA2-192f` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHA2-192f` |
| SHA2-256s | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHA2-256s` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHA2-256s` |
| SHA2-256f | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHA2-256f` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHA2-256f` |
| SHAKE-128s | `SLH-DSA-SHAKE-128s` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHAKE-128s` |
| SHAKE-128f | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHAKE-128f` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHAKE-128f` |
| SHAKE-192s | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHAKE-192s` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHAKE-192s` |
| SHAKE-192f | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHAKE-192f` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHAKE-192f` |
| SHAKE-256s | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHAKE-256s` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHAKE-256s` |
| SHAKE-256f | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/SLH-DSA-SHAKE-256f` | `https://github.com/BorealCryptosystems/bigfoot-ca/jose/alg/HashSLH-DSA-SHAKE-256f` |

The online SLH proof is a versioned JWS carried in a bounded JSON POST body,
with a protected `x5t#S256` thumbprint. The body may present the
authentication certificate and intermediates on first use. Once the CA has
indexed that certificate, `--slh-proof-reference-only` sends only the
thumbprint; an unknown reference fails without an automatic retry or
fallback. The CA verifies the signature, exact request hash, route,
logical authority, provisioner, current chain, revocation state and unique
`jti` before the operation's separate authorization. The old
`x5cInsecure` format is refused on SLH routes; classical and composite
routes retain their established behavior. The same 24 `alg` values are
used for SLH proofs, with no Pure/Hash fallback.

## Initialize and issue

`bigfoot ca init --x509-profile=SLH-DSA-SHA2-128s` creates a local root and
intermediate with one encrypted PKCS#8 file per private key. The CA's
initial service TLS certificate uses a separate classical key. A managed
listener can instead load a dedicated ML-DSA or pure SLH-DSA identity via
[serviceTLS](../../certificates/HTTPS_CLIENT_AUTH.md#identities-migration-and-reload).
Use a compatible peer for SLH-DSA in TLS. The CLI’s standard Go HTTPS
client does not negotiate SLH-DSA CertificateVerify. Keep the password
file under operator control. The CA refuses a configured issuer key that
does not match its certificate; it does not fall back to classical signing.

Before starting an SLH-DSA authority, assign a stable, nonzero
`authority.authorityId` in `ca.json` and configure a supported durable
database. Keep the identifier across restarts and issuer rotations. Only
replicas of the same logical CA may share it. The HTTP proof protocol
refuses to start without this identity. After assigning the ID, follow the
[local first-start procedure](../../docs/local-authority-store.md) or
[offline SQL initialization](../../certificates/SQL.md) before issuing.

For online issuance, obtain a Bigfoot CA JWK one-time token and run:

```sh
bigfoot ca certificate --token="$OTT" --kty=SLH-DSA-SHA2-128s \
  --password-file=key.pass leaf.example.invalid leaf.crt leaf.key
```

On this SLH path, `--password-file` and `--set-file` are read only from
regular files up to `--slh-max-bytes`; the serialized template data from
`--set` and `--set-file` has the same ceiling. The CLI refuses certificate,
key and password paths that resolve to the same file, including through a
symbolic-link parent. Use an output directory that other local processes
cannot replace while the two files are written.

SLH issuance checks the final subject and SAN names against the same name
syntax used by the SLH certificate path verifier before calling the issuer
signer. A request with an unverifiable DNS, email or URI SAN is rejected with
HTTP 400; for example, `_bad.example.invalid` cannot be issued on this
path. Correct the requested name or template and retry. The inherited
classical issuance route retains its existing name handling.

`--root` selects the service TLS trust root. `--ca-root` selects the
signing trust root used to validate the response. When the current
Bigfoot path contains the generated service TLS certificate, the CLI can
select it automatically. Use new, distinct paths in a private directory.
The CLI encrypts and reopens a generated local key before submitting the
request. A refusal or lost response can leave that key without a certificate.
Keep the key and check the outcome before issuing another request. Linux key
creation uses mode `0600`. On Windows protect the directory with its ACL.

The offline `bigfoot certificate create` command accepts `--kty` with one of
the names above and `--profile=root-ca`, `intermediate-ca`, `leaf` or
`self-signed` as appropriate. A generated key requires `--password-file`.
The normal path signs and verifies a local CSR before issuing the
certificate. `--skip-csr-signature` explicitly skips that possession check.
An existing encrypted SLH PKCS#8 key can be used with `--key=<file>` and
the same `--kty` profile; the command reads it without writing or copying
it to another file. An existing `PUBLIC KEY` SPKI file requires
`--skip-csr-signature`. `--key` and `--kty` together select this SLH
path; the classic path keeps its inherited option rules. A private key
stored unencrypted is refused by this SLH path.

`--ca` and `--ca-key` select the offline issuer for leaf or intermediate
creation. The subject and issuer may use different classical, ML-DSA or
SLH-DSA algorithms when their actual signed OIDs and keys are compatible.
An offline template can select a compatible `signatureAlgorithm` for an
RSA, ECDSA, Ed25519 or ML-DSA issuer. RSA-PSS uses the hash and salt length
encoded in its certificate signature parameters. SHA-1 certificate signing
is refused on this SLH subject path before calling the issuer signer:
Go's X.509 path verifier rejects such a certificate, although the inherited
classical issuance path can create one. Select SHA-256 or stronger in an
existing template before using it for an SLH subject. An imported 1024-bit
RSA issuer key retains the inherited Go X.509 behavior; key generation
defaults remain unchanged.
Use `--ca-password-file` for an encrypted issuer key. The issuer key must
match the certificate. For a composite CA, use the [composite signing
workflow](../../docs/composite-signing-ca.md). An incapable issuer provider is
refused. A local SLH `--ca-key` must contain one encrypted PKCS#8 PEM block;
local classical issuer keys keep their inherited formats. The local issuer
key and its password file are bounded by `--slh-max-bytes`. A missing local
path or broken link is refused; select an external key through an explicit
KMS URI with a provider scheme registered by the fork, or `--ca-kms` with
a non-file key name. A generic URL such as `file:` or `https:` is not a KMS
key reference. The SLH subject path
currently refuses `--kms`; no external CLI
KMS has been qualified. The internal Go `softkms` and the CLI's
`bigfoot-kms-plugin` are separate interfaces.

`bigfoot certificate create --csr --kty=SLH-DSA-SHA2-128s` creates a signed
PKCS#10 request and one encrypted private key file. `bigfoot certificate
inspect` reports the subject key and signature algorithms separately;
inspection alone is not chain validation.

## Issue an SLH-DSA certificate over ACME

An ACME provisioner without `signaturePolicy` requires the issuer and
subject to use the same SLH-DSA profile, including Pure or Hash mode.
To issue under a classical, ML-DSA, composite or different SLH-DSA CA,
authorize the exact subject in `signaturePolicy.allowedProfiles` on the
ACME provisioner. The [subject policy guide](../../docs/signature-subjects.md)
compares the JWK and ACME defaults. For example, a classical CA accepts
an SLH subject by default through JWK, while ACME requires an explicit list.
ACME and the authority must share the transactional store for issuance.

```sh
bigfoot ca certificate --acme=https://ca.example.org/acme/production/directory \
  --kty=SLH-DSA-SHA2-128f --root=service_tls.crt --ca-root=issuer-root.crt \
  --acme-account-file=account.jwe --acme-account-password-file=account.pass \
  --password-file=key.pass --webroot=/srv/www \
  www.example.org www.crt www.key
```

`--root` authenticates HTTPS. `--ca-root` anchors the issued chain.
The CLI opens or creates a separate encrypted ACME account key (ES256
by default). Protect its password separately from the subject key.
The subject key stays local and signs the CSR. The CLI records the
order URL in `www.crt.order` by default. Keep this reference and the
account file if the request terminates before the chain is installed.
This flow excludes external account binding, KMS keys, one-time tokens,
custom templates and offline issuance.

HTTP-01 requires a reachable DNS name or IP address. Each additional
`--san` must also pass authorization. Use an existing trusted webroot or
`--standalone` (the default, listening on port 80). Behind a proxy, set
`--http-listen` to the local address that receives challenge requests.
Use DNS-01 for wildcard identifiers. See
[ACME identity validation](../../docs/signature-subjects.md#acme-identity-validation)
for manual TXT and standalone TLS-ALPN validation.

The CLI checks the signed CSR, returned key, identifiers and server
authentication path before installing the certificate. It does not check
revocation.
The CSR limit is 1 MiB. The PEM response is bounded by the smaller of
`--slh-max-bytes` and 16 MiB, with at most 33 certificates. Each ACME
request has a ten-minute ceiling. A timeout after finalization does not
prove that issuance failed. Check the order with the CA before retrying.

Use two new paths in a protected directory, even with `--force`. The CLI
writes the encrypted PKCS #8 key first, then the leaf-first PEM chain.
The two writes are not atomic. After an I/O failure, preserve any key
file and check both outputs before requesting another certificate.

## Verify and revoke

`bigfoot certificate verify --roots=<signing-root.pem> <certificate.pem>`
validates a SLH-DSA chain. Add `--verify-crl --crl-file=<crl.der>` for a
direct leaf CRL, or provide `--crl-endpoint=<URL>`. Without a CRL file or
endpoint, the first CRL distribution point in the leaf is used. CRL
retrieval occurs only when `--verify-crl` is requested, accepts HTTP(S),
does not follow redirects and uses the same 30 second supervision ceiling
as the composite CLI verifier. A timeout leaves the check unsuccessful; it
does not establish whether the certificate is revoked. An HTTPS URL
uses normal TLS verification. Treat certificate supplied URLs as untrusted
when deciding whether the CLI may contact them. A successful verification
without `--verify-crl` does not establish revocation status. The library
also verifies delta, indirect and partial-reason CRL proofs when callers
provide the full applicable evidence; this CLI route accepts one direct
leaf CRL.

`bigfoot ca revoke --token=<revocation-OTT> <serial>` uses the existing CA
authorization and updates the CRL. The CA's HTTP logs omit the raw token.
The `audit-json` and `audit-txt` formats can record its SHA-256 digest as
`ott_sha256`. Protect this correlation value. Ordinary `json` and `text`
logs omit it.
For an SLH X5C authentication certificate, `bigfoot ca revoke --cert=<file>
--key=<file> --authority-id=<id> --provisioner-id=<id>` uses the signed
body proof over service TLS. The target serial and reason are bound to
the proof; the X5C provisioner must authorize the revocation. This path
does not use SLH mTLS.

## Limits and current compatibility

The CA defaults to 192 KiB for an SLH `/sign` JSON request through
`authority.slhRequestLimitBytes`. This configurable maximum exceeds twice
the largest minimal CSR JSON body measured across the 24 profiles; larger
names or template data may require a higher setting. The CLI's global
`--slh-max-bytes=<bytes>` (or `BIGFOOT_SLH_MAX_BYTES`) defaults to 208 MiB
for an aggregate local input or response. Neither maximum is preallocated
on ordinary operations.
Individual DER objects are limited to 36 MiB, with separate depth and
element budgets. Raising a limit can increase peak memory and CPU use.
The versioned SLH proof has its own configurable defaults: 96 KiB for a
compact JWS and a CSR DER, 64 KiB for one certificate DER, 256 KiB for the
presented chain, four certificates including the leaf, 96 KiB for other
decoded application content, 768 KiB for the encoded HTTP body, 1 MiB for
the response, and 16 KiB for protocol-specific headers. The separate
`authority.slhProof.maxResolutionBytes` limit defaults to 768 KiB and
bounds a reference-only lookup's cumulative public leaf, directory and
historical issuer-path records. `maxBodyBytes` bounds only the HTTP body;
raising it does not raise the resolution limit. Issuance and indexing do not
use the resolution limit as a write cap. If enough cross-signed historical
paths accumulate, reference-only proof fails closed under the current
resolution limit; the client can present the certificate and chain again,
subject to the ordinary proof limits. There is no automatic retry. Local
database reads can allocate a record before applying the resolution limit;
plan the database size and resource budget accordingly. These are maxima,
not preallocations. They are independent of the composite lifecycle limit,
which defaults to 2 MiB on this fork and can be configured separately.
The body limit is enforced during reading, including chunked requests.
The JSON nesting limit counts the entire envelope, including its outer
object and the `request` object. An envelope beyond 10,000 nesting levels
is rejected. In particular, a request with 9,999 nested arrays that an
older Go decoder path admitted is now refused; reduce the nesting.
Validating a near-limit proof can still consume multiple times its size in
memory and CPU. Configure a larger limit only with a corresponding
resource budget on the CA and its proxies. The capability matrix reports
the 24 local X.509 profiles on the supported Go toolchain, while external KMS rows
say `not_verified` until a provider is actually qualified. A provider
name alone does not authorize signing; the issuer signer and certificate
are bound at CA startup by signing and verifying a challenge. The
`not_verified` status describes the absence of provider interoperability
qualification; it does not by itself block startup when that runtime
proof succeeds. No external KMS is claimed as qualified by this check.

## Versioned application proof

For SLH authentication, `ca renew`, `ca rekey`, `ca sign` with `--x5c-cert`,
`ca revoke` with `--cert`, and `ssh certificate` with an X.509
authentication certificate send the versioned proof in a bounded HTTPS
POST body. The signature covers the operation, HTTP method, route,
parameters, logical CA ID, provisioner ID, certificate thumbprint and
the exact application request hash. Possession of a certified key does
not grant an operation by itself: the CA also checks the current chain,
revocation state and that route's provisioner policy. Renew retains the
identity and key; rekey requires a CSR signed by the replacement key.

Set `--authority-id` to the CA's stable logical ID and `--provisioner-id`
to the authorizing provisioner's stable ID. `--root` trusts the service
TLS certificate; `--ca-root` trusts the X.509 signing path. Use
`--x5c-chain` to provide intermediates when the authentication certificate
file does not contain them. The first successful presentation can index
the certificate and chain. Later, `--slh-proof-reference-only` omits
their DER and requires the CA to resolve the exact thumbprint; it does
not silently retry with a full presentation.

The X5C v1 signing path accepts a composite issuing CA as well as classical,
ML-DSA and SLH issuers. With a composite issuer, explicitly enable
`authority.slhProof.enabled`, retain the logical `authority.authorityId`,
and list the permitted SLH subject profiles in the X5C provisioner's
`signaturePolicy.allowedProfiles`. The provisioner's roots authenticate the
X5C credential; `--ca-root` validates the resulting issued chain. A managed
issuer registry requires a fixed binding for this provisioner. The proof
cannot choose another issuer. Renewal, rekey and revocation of the issued
SLH leaf use the same versioned holder proof and their separate operation
permissions. Each command makes one mutation request and does not replay
it after an uncertain response.

The CA admits at most `GOMAXPROCS` concurrent SLH proof and chain
validations per active authority. This capacity is captured when the
authority first validates a proof. A saturated authority returns HTTP 503
without consuming the proof's `jti`. A client may retry with backoff while
the proof remains valid, or create a new proof after it expires. A one-shot
CLI command does not automatically retry this response.

Administrative commands using a local SLH certificate select the same
proof through `--admin-cert` and `--admin-key`, with `--password-file` or
`--admin-password-file` for the encrypted key. GET and DELETE first POST
the proof to `/admin/auth/proof`, then send a short, single-use handle
on the exact target route. POST, PUT and PATCH carry the proof directly
with their application JSON. The CA checks the current administrator
record and role for each operation and again when a handle is redeemed.
An expired, consumed, foreign-route or foreign-parameter handle is refused.
The handle is a temporary bearer credential and must travel over TLS.
The 24 SLH profile identifiers used in JWS include Bigfoot CA private
names for profiles without a standardized JOSE name.
The proof does not enable Admin features that the standalone CA does not
implement. External account key administration remains unavailable there,
and provisioner and ACME account policy routes retain their existing
standalone refusals. Authority policy and provisioner webhooks use their
existing standalone responders.
`ca token --x5c-cert` is an inherited token command; it does not produce
an SLH v1 application proof and refuses SLH certificates. A certificate
with a classical subject key signed by an SLH issuer is also refused for
this legacy X5C token. The CA refuses legacy `x5cInsecure` on SLH routes.
With `ca renew --offline` or `ca rekey --offline`, the local Authority
validates the old certificate chain against its current anchors, signs
and verifies a fresh local challenge with the old key, then applies the
provisioner's renewal policy and revocation check. Rekey also verifies the
replacement CSR. No network JWS, `authority-id` or HTTP replay store is
needed for this local operation; the certificate, key and `--ca-config`
inputs retain their inherited CLI roles.

The SLH online client uses a local encrypted subject key and a JWK
one-time token for issuance. Renewal and rekey use a compact signed
proof tied to the old certificate, its subject key and the requested
operation. An existing encrypted SLH key can be selected with
`ca rekey --private-key`; its file is not rewritten. Combining an
existing `--private-key` with `--out-key` is refused because it would
create a persistent copy of the secret. To migrate from that combination,
keep the supplied encrypted key at its existing path and write only the
new certificate with `--out-cert`.

When the old certificate has an SLH subject key, omitting `--kty` creates
a new key of the same SLH profile. A different profile requires a separate
issuance authorization. The old key signs the rekey proof and the new key
signs the replacement CSR. The CA can use an SLH, classical, ML-DSA or
composite issuer according to its existing configuration.
A new key is written to one encrypted PEM file, with the
inherited encrypted PEM representation for RSA and ECDSA. A supplied
`--private-key` remains at its original path. The command verifies the
returned SPKI, signing path, issuer, new serial, subject, SAN and usages
before accepting the replacement. Generated keys are encrypted and checked
before dispatch. For in-place replacement the CLI reports a protected
`.bigfoot-rekey-*.key` file in the target directory. It keeps the original
until validation and then renames the replacement. Preserve the reported
file if the result is uncertain. Separate new paths keep the old pair intact.

`ca renew --daemon` and `ca rekey --daemon` use the CA renewal
schedule. `--renew-period` or `--rekey-period` must be positive and shorter
than the certificate validity; each is exclusive with `--expires-in`.
Daemon mode enables `--force`, reloads the current certificate and encrypted
key for each operation, and uses the resulting output paths for the next
iteration. SIGINT and SIGTERM stop the loop. SIGHUP requests an immediate
iteration. A rekey failure after key preparation stops the daemon for
reconciliation. Earlier failures use the one-minute retry interval.
Certificate and key installation are separate operations. After an
interruption check that the certificate and key match before restarting.
`--private-key` and an external KMS cannot be combined with daemon rekey:
the former would reuse a supplied key, and the latter has no qualified
key generation path for this command.
On SLH renew/rekey, an explicit `--kms` with only local key files is
refused before contacting the CA, because the file signer would otherwise
ignore the selected KMS. For a local encrypted key, omit `--kms`; for a
KMS key, supply its provider URI and a signer that actually supports the
certificate's subject algorithm. Rekey from a KMS key requires an
existing new key through `--private-key`; the CLI does not create it.

SLH-signed ACME accounts, SLH mTLS identities, and an external CLI KMS plugin are
not qualified by these commands. Existing classical and composite
commands retain their own verification and key handling paths.
