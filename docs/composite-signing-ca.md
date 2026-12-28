<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Operate a composite signing CA

Bigfoot CA 0.4.0 uses one active issuer per authority. The issuer signs
certificates and CRLs with both components of its key. A subject can use a
different [RFC 10073 profile](../crypto/composite/README.md) when its
provisioner explicitly permits that profile. The HTTPS service has a
separate key, certificate and trust anchor.

## Create a software CA

Check [software build requirements and provider availability](composite-profiles.md#software-build)
on the CA and on each client. Run `bigfoot capabilities` locally. This
reports compiled features. It cannot establish that a particular configured
key works. The two Brainpool profiles require the OpenSSL 3 software
backend. No hardware is required.

Choose an empty, private `BIGFOOTPATH`. The following example uses two
loopback listeners. Provide an existing, owner-readable password file
outside the PKI directory. Keep the password out of arguments and logs.

```sh
umask 077
export BIGFOOTPATH="$HOME/example-ca"
bigfoot ca init --deployment-type standalone --name "Example CA" \
  --dns 127.0.0.1 --address 127.0.0.1:9000 \
  --acme-address 127.0.0.1:9001 --acme-public-url https://127.0.0.1:9001 \
  --provisioner example-jwk --acme --password-file ./ca.pass \
  --x509-profile id-MLDSA44-Ed25519-SHA512
```

The profile becomes `authority.x509Profile` in `config/ca.json` and selects
the intermediate's key. A newly generated root defaults to this profile.
For a standalone CA using local files, select `--root-x509-profile` independently.
For example, add `--root-x509-profile classic` above for a classical root,
or use `--root-x509-profile id-MLDSA44-Ed25519-SHA512 --x509-profile ML-DSA-65`
for a composite root and ML-DSA intermediate. Each role can use a supported
classical, ML-DSA, SLH-DSA or RFC 10073 profile. Use the independent HTTPS
trust file when either authority requires a separate service identity.
With PKCS #11, independent profile selection requires two supported
composite profiles on the same instance.

For a local import, specify the root's actual profile, `--root`, `--key`
and `--key-password-file` to `ca init`. The original encrypted key must
match the entire public key of the self-signed root. Provide the original
protected files in place. Initialization does not create a second private
key file for the imported root. Keep the root signing
key offline after initialization. The intermediate's entire validity
interval stays within the root's validity, including for imported roots.
For the first start with a new, empty local database, follow the
[local authority storage guide](local-authority-store.md) and use
`--initialize-local-store` once. Never use it to replace a missing store.

## Choose a key manager

Select the storage mode when initializing the authority. A change of
manager is an operator-controlled key operation. Editing the reference in
`ca.json` does not convert an existing key.

| Mode | Selection | Issuer profiles |
|---|---|---|
| Local file | Omit `--kms` and use a file path in `key` | All 18 composite profiles with the required software backend |
| Managed software pair | Add `--kms=softkms` to the initialization example above | All 18 with OpenSSL 3, 16 on the portable build without Brainpool |
| PKCS #11 | Use `--kms=pkcs11` and the provider and component URIs | Only the supported subset below, subject to the token and mechanisms |

For a local composite PKCS#8 file, set `key` to the file path and omit
`kms` entirely. An empty `"kms": {}` does not select local mode.
Use `bigfoot-ca config check ca.json` to diagnose a mismatch before
startup. The offline check does not open the key or prove possession.

For SoftKMS, start in an empty directory. Use a composite
`--x509-profile`. An independent `--root-x509-profile` must also be
composite. The manager generates the two components of each CA key
together and stores one encrypted PKCS#8 object per pair. Do not pass
imported root keys, provider URIs or individual component references.
Keep the generated `kms` and `key` settings together. For example, a
Linux configuration can contain these top-level fields

```json
{
  "kms": {"type": "softkms"},
  "key": "softkms:composite=%2Fvar%2Flib%2Fbigfoot-ca%2Fsecrets%2Fintermediate_ca_key"
}
```

The value following `composite=` is the canonical absolute path encoded
with Go's `url.QueryEscape`. Use the generated reference for your own
directory. A plain filesystem path, a missing manager type, extra manager
options or a mismatched pair fails validation or startup. There is no
fallback to the local loader. A password or key error does not disclose
which part failed. At startup the CA rejects a SoftKMS proof
that takes 300 seconds or longer. This check cannot preempt a synchronous
cryptographic operation.

Each local CA key is one encrypted PKCS#8 object. Do not keep an additional
working copy or use an individual component for any other operation. With
PKCS #11, both signers must be on the same configured KMS instance. The
current PKCS #11 initialization path accepts only profiles with OIDs ending
in .39, .45 or .49. Check the provider's support separately. Mixing a local
key with a KMS key or using two KMS instances is unsupported.
Keep both roles on the same instance. Never export a component for
individual use, rotate one component independently or retain an extra
persistent copy of the private pair. SoftKMS runs in software and needs
no hardware token. Protect the files, password source and process memory.

At startup the service checks the issuer's public key against the configured
certificate and verifies both signatures on a fresh challenge. A mismatch
or unavailable component prevents activation. There is no single-signature
fallback. Replace the entire issuer under operator control. Keep historical
public chains and the ability to revoke and publish CRLs for outstanding
certificates when planning a rotation.

## Issue a certificate offline

Use a dedicated offline CA and its own issuance register. `certificate sign`
reads the explicitly trusted issuer certificate and its single encrypted
private key file. It cannot register a serial with a running service, check
its current revocation database or apply online provisioner policies.
Keep online CA private keys within their service boundary.

```sh
bigfoot certificate create --csr --kty id-MLDSA65-ECDSA-P256-SHA512 \
  --password-file leaf.pass host.example.org host.csr host.key
bigfoot certificate sign --password-file offline-ca.pass \
  host.csr offline-issuer.crt offline-issuer.key > host.crt
bigfoot certificate bundle host.crt offline-issuer.crt host-chain.crt
```

Protect the output directory and select a new output path before using
shell redirection. The issuer and CSR can use distinct composite profiles.
For an intermediate, supply `--profile intermediate-ca` and a separate new
CSR. The issuer must permit another CA at that depth. The built-in
`leaf` and `intermediate-ca` templates are supported. Custom templates,
direct CSR extension copying, unsupported critical extensions, constrained
issuer policies and token references are rejected by this offline path.
A default lifetime is capped by the issuer's expiration. The command
rejects an explicit validity interval extending beyond the issuer.
The two bundle inputs contain only PEM certificates. Put the leaf first
and the immediate issuer first in the second file, followed by any higher
issuers in order. The command preserves the original DER, checks each
direct issuer and signature, and refuses repeated certificates, malformed
blocks, trailing data and output paths that alias an input. The complete
chain must fit the transport limit of 33 certificates and 256 KiB including
TLS framing. Keep the output directory under operator control.

Use `certificate inspect --bundle --format pem` to read back every DER
object. Local PEM input for this operation and for `certificate verify`
must contain certificates only. Assembly and inspection do not establish
trust or revocation status. Verify separately against an explicit trust
anchor and supply the expected leaf usage.

## Authorize subjects

A composite CA permits just its own signing profile by default. For example, write
this complete replacement allowlist to `signature.json` to authorize a
different profile and exclude the issuer's own profile.

```json
{"allowedProfiles":["id-MLDSA65-ECDSA-P256-SHA512"]}
```

For the new file-managed CA above, apply the rule separately to each
intended provisioner before the first start. The last command requires an
empty, reserved local store. On subsequent starts, omit
`--initialize-local-store` and open the original store.

```sh
cfg="$BIGFOOTPATH/config/ca.json"
bigfoot ca provisioner update --ca-config "$cfg" --signature-policy signature.json example-jwk
bigfoot ca provisioner update --ca-config "$cfg" --signature-policy signature.json acme
bigfoot-ca "$cfg" --password-file ./ca.pass --initialize-local-store
```

The provisioner field is `signaturePolicy.allowedProfiles`. Use one to
48 distinct, exact subject names across all signature families. A malformed, empty, duplicated or
unavailable selection is rejected. Restrictions on names and usages still
apply. Removing the field restores the defaults for that issuer. Review the
[provisioner administration guide](composite-profiles.md#provisioner-configuration)
before modifying a running CA. A removed profile can prevent renewal of
previously issued subjects.

Use the same policy with a classic, ML-DSA or SLH-DSA issuer to authorize a
composite signing subject. A composite issuer can also sign a native or
SLH-DSA subject using [these enrollment and proof options](signature-subjects.md).
A signer is always selected from the authority configuration. Supplying
a different profile in a request cannot change that signer. Keep the
service TLS identity separate when an issuer has a composite parent.

## Request a certificate

Distribute the public trust anchors through an authenticated channel.
`--root` verifies HTTPS, and `--ca-root` verifies the returned certificate
path. In the example above their source files are
`certs/service_tls.crt` and `certs/root_ca.crt`. Run the following client
commands from a separate private directory with the two trusted public
files. The generated HTTPS certificate is a self-signed Ed25519 server
leaf. Its key can authenticate the service and has no CA signing rights.
Clients pin the exact certificate. Distribute a new pin through an
authenticated channel when replacing this identity, even when reusing the
same public key. A manually configured HTTPS chain can still use a
separate TLS CA.

The service key is a separate encrypted PKCS#8 file. The startup password
also unlocks local CA keys protected with that password. Protect the
password file separately from the keys and restrict access to the service
account. Compromise of the shared password affects every accessible key
file protected with it.

A successful health request checks the connection only. It does
not exercise issuance. A listener requiring client authentication also
needs `--client-cert` and `--client-key` on the health command.

```sh
bigfoot ca health --ca-url https://127.0.0.1:9000 --root service_tls.crt
```

For ACME, select a DNS name under your control and serve the chosen
webroot on HTTP port 80 for that name. Protect the local directory and
use separate, existing `leaf.pass` and `account.pass` files. The two commands below are alternatives. The first
generates the encrypted key locally. The second takes a complete, signed
PKCS#10 request and does not require the subject's private key.

```sh
directory=https://127.0.0.1:9001/acme/acme/directory
bigfoot ca certificate --acme "$directory" --webroot ./www \
  --acme-account-file account.jwe --acme-account-password-file account.pass \
  --order-file leaf.order \
  --root service_tls.crt --ca-root root_ca.crt --password-file leaf.pass \
  --kty id-MLDSA65-ECDSA-P256-SHA512 www.example.org leaf.crt leaf.key
bigfoot ca sign --acme "$directory" --webroot ./www \
  --acme-account-file account.jwe --acme-account-password-file account.pass \
  --order-file signed.order \
  --root service_tls.crt --ca-root root_ca.crt request.csr signed.crt
```

For a composite CSR or a generated SLH-DSA signing key, the CLI opens the
encrypted account at `--acme-account-file`, creating it before the first order
only if absent. An invalid credential never triggers registration of another
account. Omitting `--acme-account-password-file` prompts for the account
password. Use a fresh `--order-file` path for each order. Its default is
`<crt-file>.order`. The CLI saves the validated order URL privately before
answering challenges. Keep the file, account and encrypted subject key after
an interruption. If the URL is missing, the outcome may be unknown. Do not
guess an order from its names or automatically resubmit. The KEM-only
`--retrieve-order` command cannot recover a signed CSR order.

ACME finalization for a composite subject requires the CSR with both signatures. The server derives
the subject algorithm from the request. The client validates the exact public
key and the path to the local signing root. The separate
[KEM enrollment protocol](../cli/docs/ml-kem.md) cannot authorize a
signing CSR. A failed command can leave the encrypted local key on disk.
Preserve it and investigate the order before making another request.

X5C can also authorize issuance by a composite signing CA. Configure an
explicit subject profile list on the X5C provisioner. Classical and ML-DSA
subjects use its ordinary token path; SLH subjects use the
[versioned X5C application proof](../cli/docs/slh-dsa.md). The authentication
chain has its own configured trust roots. Managed X5C issuance requires a
fixed issuer binding and does not accept a client-selected generation.
This does not enable composite subject proofs for the X5C adapter.

The native JWK path uses `POST /sign` with a signed CSR and a provisioner
token. The CLI commands `ca certificate` and `ca sign` take `--ca-url`
instead of `--acme` for that path. Keep the one-time credential private.
Before installing a native composite response, the CLI compares the signed
subject and SAN encodings, subject key and profile, and verifies the path
for every declared purpose. Use a signature-only key. Request a specific
extended key usage in the CSR if the default TLS server or client usages
are inappropriate. A template that rewrites the requested identity or
explicit usage is rejected. Renewal retains the full key and rekey replaces
**both** components with a fresh key of the same profile.

Composite rekey always keeps the original pair. Choose two new output paths.
The defaults append `.new` to each input name. Existing outputs are rejected
even with `--force`. The CLI saves the encrypted replacement key before asking
the CA to rekey. If the response or output fails, retain the replacement key
and original pair, investigate the issuance outcome and leave the original
identity in service until both replacements have been verified. On a late
certificate installation failure the CLI also tries to save the verified public
chain as a private `.bigfoot-rekey-*.crt` file next to the new key. It reports
the recovery path only after a successful write and still exits with an error.

```sh
bigfoot ca renew --ca-url https://127.0.0.1:9000 \
  --root service_tls.crt --ca-root root_ca.crt --password-file leaf.pass \
  --out renewed.crt native.crt native.key
bigfoot ca rekey --ca-url https://127.0.0.1:9000 \
  --root service_tls.crt --ca-root root_ca.crt --password-file leaf.pass \
  --out-cert replacement.crt --out-key replacement.key renewed.crt native.key
```

`POST /renew` and `POST /rekey` use a composite proof with the old
certificate chain in the protected `x5cInsecure` header. Rekey also binds
the replacement CSR. The algorithm must match the certificate's **subject**
key. For OID suffixes .39, .40,
.45, .46 and .49 the respective algorithm names are `ML-DSA-44-Ed25519`,
`ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384` and
`ML-DSA-87-ES384` from
[the JOSE composite signatures draft](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs).
The remaining thirteen use `urn:oid:` followed by the complete RFC 10073 OID,
a private Bigfoot convention confined to these proofs. This uses the
collision-resistant name mechanism in [RFC 7515 section 4.1.1](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.1).
No general JOSE registration or third-party compatibility is implied.

For a planned change of the full issuing pair, follow the
[issuer retirement procedure](issuer-retirement.md) before activating
the next generation.

For a composite subject under a non-composite issuer, select the signed
proof handler by sending `Bigfoot-Proof: composite-x5c` on `POST /renew` or
`POST /rekey`. This header provides no authorization. The service requires
the old key's signed proof, checks the locally recorded leaf and current
issuer, and enforces the current JWK provisioner policy. For ACME, use a new
authorized order. Revoke through the issuing account or an authorized
provisioner. A composite subject key cannot serve as a revocation JWK.

The Go SDK methods `Client.RenewWithCompositeProof` and
`Client.RekeyWithCompositeProof` accept a context, the signed proof and a
positive byte limit on the proof and each encoded message. Rekey also
takes the complete DER CSR. Use the trusted service origin and a verified
HTTPS transport. These calls exclude ambient client identities, session
resumption, redirects and automatic retries. A proof above 512 KiB goes
in the JSON `token` field instead of the bearer header. The caller must
check the returned public key, identities, new serial and chain against
the trusted CA. Loss of the response can leave an issued certificate.
Do not infer that no issuance occurred from a transport error.
