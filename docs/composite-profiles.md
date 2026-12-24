<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Composite subject and issuer profiles

Bigfoot CA 0.4.0 distinguishes a certificate's subject key from its issuer's
signature. An authority has one active signing identity. A provisioner may
restrict subject algorithms independently. Use `bigfoot capabilities` on
each server and each client before selecting an algorithm. Software support
alone does not establish that a particular KMS can perform the operation.

See the [signature registry](../crypto/internal/sigprofile/registry.go) for the 18
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) names and the
[composite KEM registry](../crypto/compositekem/profile.go) for the 12
experimental [LAMPS draft 24](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-24)
names. Use the exact case and include `id-` where present. The three pure
[RFC 9935](https://www.rfc-editor.org/rfc/rfc9935) KEM names are
`ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`.

## Software build

No special hardware is required. The Brainpool P256r1 and P384r1 profiles
use the [OpenSSL 3 EVP EC implementation](https://docs.openssl.org/3.0/man7/EVP_PKEY-EC/).
Install matching OpenSSL 3 development headers and libcrypto, a C compiler
and the Go toolchain pinned by `go.work`. Linux amd64 with cgo includes this
backend by default. Each operation uses its own OpenSSL library context
with the built-in default software provider. The optional tag shown below
also selects the backend on other source targets with matching headers
and libraries. From the workspace root run

```sh
mkdir -p bin
CGO_ENABLED=1 go build -tags bigfoot_openssl -o ./bin/ ./cli/cmd/bigfoot ./certificates/cmd/bigfoot-ca
CGO_ENABLED=1 go test -tags bigfoot_openssl ./crypto/compositekem ./crypto/internal/brainpool
```

The runtime must provide the matching libcrypto and allow the requested
curves. Builds without this backend refuse the two Brainpool KEM profiles
and the two Brainpool signature profiles. A failure never selects a weaker
algorithm. Use the [independent interoperability test](../cli/command/crypto/testdata/interop/README.md)
to check the installed KEM implementation.

## Local key operations

Work in an operator-controlled private directory. Use a separate protected
password file for each key, or omit `--password-file` for a secure prompt.
Profiles require new destination files and encrypted private keys. File
passwords exclude trailing whitespace. Never use a CA key as a subject or
message-signing key.

```sh
umask 077
bigfoot crypto keypair --kty id-MLKEM768-X25519-SHA3-256 --password-file kem.pass kem.pub kem.key
bigfoot crypto key inspect kem.pub
bigfoot crypto key public --password-file kem.pass kem.key
bigfoot crypto key fingerprint kem.pub
bigfoot crypto key format --der --out kem.spki kem.pub
bigfoot crypto key encapsulate --secret-out sender.secret kem.spki transport.ct
bigfoot crypto key decapsulate --password-file kem.pass --secret-out recipient.secret kem.key transport.ct
```

The encapsulation input is a PEM or DER SubjectPublicKeyInfo. The ciphertext
is binary. Each secret is 32 bytes and must be kept private. The CLI refuses
standard output for secrets. A modified ciphertext may yield a different
secret without an error. Authenticate the exchange in the consuming
protocol before using the secret. Remove secret files when no longer needed.
If an output fails, inspect the new files before retrying. Multi-file writes
are not atomic.

```sh
bigfoot crypto keypair --kty id-MLDSA44-Ed25519-SHA512 --password-file sign.pass sign.pub sign.key
signature=$(bigfoot crypto key sign --key sign.key --password-file sign.pass message.bin)
bigfoot crypto key verify --key sign.pub --signature "$signature" message.bin
```

The signature covers the whole message with an empty context. Both
components must verify. A KEM cannot sign. A signature key cannot
encapsulate. Key formatting can change the armor of an encrypted KEM
container while retaining its ciphertext. Export of a composite signing
private key or of a single component is refused.

## Provisioner configuration

For local files and explicit `--kms=softkms`, the software backend supports
the same 18 profiles when OpenSSL 3 is available. The two Brainpool
profiles are unavailable on a portable build without that backend.
PKCS #11 has a separate profile and mechanism selection. Check the
[key manager configuration](composite-signing-ca.md#choose-a-key-manager)
before creating keys. For a provisioner, [renewal overrides](signature-subjects.md#renewal-overrides)
and subject profile selection are separate controls.

For issuer credentials, startup verification, and the ACME authorization
path, see [Composite signing CA](composite-signing-ca.md).

Use [the ACME proof and storage guide](../cli/docs/ml-kem.md) before
activating KEM enrollment. A KEM provisioner needs the `acmePoP` service.
Administration refuses KEM configuration without this service. The following
`kem.json` selects one composite subject and permits a non-composite issuer.

```json
{
  "kemEnrollment": {
    "allowedMethods": ["acme-pop-01"],
    "defaultMethod": "acme-pop-01",
    "requireCryptographicProof": true
  },
  "kemPolicy": {
    "allowedProfiles": ["id-MLKEM768-X25519-SHA3-256"],
    "requireCompositeSubject": true,
    "requireCompositeIssuer": false,
    "allowAlgorithmFallback": false
  }
}
```

Set `requireCompositeIssuer` to true to require an active composite signing
identity. To allow pure KEM subjects set `requireCompositeSubject` to false
and list their names explicitly. Both objects are required together.
No algorithm fallback or noncryptographic proof is accepted.

A JWK or ACME provisioner can restrict signing keys through a separate
`signature.json` under any supported issuer. The following policy permits
only a composite ML-DSA-44 and Ed25519 subject.

```json
{"allowedProfiles": ["id-MLDSA44-Ed25519-SHA512"]}
```

An explicit list replaces the defaults. Include every permitted subject.
Use `RSA`, `ECDSA`, `Ed25519`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`,
one of the 24 exact X.509 names in the [SLH registry](../crypto/slhdsa/profile.go)
or a supported RFC 10073 name. For example, a CA with a composite signing
key can explicitly allow `{"allowedProfiles":["Ed25519","SLH-DSA-SHA2-128f"]}`.
This excludes the CA's own profile. Algorithm-specific key validation,
proof, name and key usage checks continue to apply.

Without a list, a composite CA accepts only its own signature subject
profile. Other CAs require an explicit list to issue a composite subject.
The native ML-DSA path keeps its same-parameter requirement for non-SLH
requests. The default ACME SLH path requires the matching SLH issuer.
See [subject selection and lifecycle](signature-subjects.md) for native
keys and [composite issuance](composite-signing-ca.md) for paired keys.
The corresponding declarative field is `signaturePolicy`. Add it alongside
`kemEnrollment` and `kemPolicy` inside an ACME provisioner, or by itself
inside a JWK provisioner. Existing name policies still apply. Each CLI policy
file is bounded to 16 KiB. Empty, duplicate or unavailable profiles fail.

For local administration by file, select `--ca-config` explicitly. For example

```sh
bigfoot ca provisioner add --ca-config ca.json --type ACME --kem-policy kem.json proof
bigfoot ca provisioner list --ca-config ca.json
bigfoot ca provisioner update --ca-config ca.json --signature-policy signature.json proof
bigfoot ca provisioner update --ca-config ca.json --disable-kem proof
bigfoot ca provisioner update --ca-config ca.json --disable-signature-policy proof
bigfoot ca provisioner remove --ca-config ca.json proof
```

Run as the configuration owner. Keep the parent directory private, exclude
other editors and reload or restart the CA after updating the file. Writers
check the original configuration digest and take an exclusive `ca.json.lock`
before replacing the file. If interrupted, confirm no writer is active and
inspect the configuration and any partial sibling file before removing a
stale lock. An authority managed by the admin API rejects file-based edits.

## Authenticated administration

For an admin-managed CA use the same add, update and remove commands with
`--ca-url`, `--root`, `--admin-cert`, `--admin-key` and
`--admin-password-file` in place of `--ca-config`. Use `list --admin`
with those credentials to list the policy metadata. Changes to protected
provisioners require a super administrator and exclusive ownership of the
local administration store. A remote management provider that cannot
preserve these fields is unsupported.

The existing `POST /admin/provisioners` and `GET /admin/provisioners/{name}`
use the [provisioner protobuf JSON schema](../third_party/linkedca/spec/linkedca/provisioners.proto).
Put the policy fields under `details.ACME` or `details.JWK` as appropriate.
Read the complete record before sending `PUT /admin/provisioners/{name}`.
Keep the opaque `kemRevision` for ACME or `policyRevision` for JWK.
After a successful change use the new revision from the response.
To disable KEM remove both objects and send `disableKem: true`. To remove
the signature allowlist omit it and send `disableSignaturePolicy: true`.
These one-shot actions do not persist. A disabled profile retains a revision.

For `DELETE /admin/provisioners/{name}` send `If-Match` with the current
revision in double quotes. The CLI obtains it automatically. A stale write,
missing revision or silent policy loss is refused. After a conflict or an
uncertain response, read the record again before choosing the next action.
A revision does not grant permission. Orders remain subject to the current
policy both at reservation and immediately before the signing claim. The
authority publishes updated policy in the cache only after confirming the
write. A failed update leaves the last confirmed policy in memory. An
unconfirmed exclusive SQL owner stops serving until recovery.

## Client request boundaries

The CA client refuses redirects, including for signing, renewal, rekey and
revocation over a caller-supplied transport. Configure the final HTTPS
endpoint directly. A redirect or interrupted response cannot establish
that a mutation had no effect. Check the recorded outcome before acting.
For ACME orders, see [cancellation and recovery](../certificates/ACME_ACCOUNT_ORDERS.md#cancellation-and-recovery-in-the-go-client).

## Certificate inspection and verification

```sh
bigfoot certificate inspect --bundle --format json issued.pem
bigfoot certificate verify --roots roots.pem --host kem.example issued.pem
bigfoot certificate verify --roots roots.pem --verify-crl --crl-file issuer.crl issued.pem
```

Inspection reports the subject key and signature independently. Verification
uses an ordered leaf-first bundle and separately approved local anchors.
Supplying a root in the response does not establish trust. KEM verification
checks the encapsulation-only key usage. The host check binds a name and
does not turn a KEM into a TLS authentication key. With `--verify-crl` a
fresh, valid, complete direct DER CRL must cover the leaf. A missing,
malformed or expired proof is indeterminate. This operation checks the leaf
only. It does not check intermediate revocation or provide OCSP for KEM.

### Download CA certificates

Use an independently approved root to verify the HTTPS connection. These
commands print PEM or save it to an optional final path. An HTTPS response
does not establish trust in any downloaded anchor.

```sh
bigfoot ca roots --ca-url=https://ca.example --root=tls-root.pem
bigfoot ca roots --pem --ca-url=https://ca.example --root=tls-root.pem
bigfoot ca federation --ca-url=https://ca.example --root=tls-root.pem
bigfoot ca intermediates --ca-url=https://ca.example --root=tls-root.pem --ca-root=issuer-root.pem
bigfoot ca intermediates --pem --ca-url=https://ca.example --root=tls-root.pem --ca-root=issuer-root.pem
```

The `--pem` switch selects the PEM response instead of JSON for roots and
intermediates. Federation uses JSON. The CLI rejects redirections,
ambiguous bundles, repeated certificates and non-CA entries. It preserves
the order and DER encoding of the certificates. Intermediates must also
form an issuer-first chain to a locally approved `--ca-root`, independently
of the TLS trust store. Check each root fingerprint before installation.
These downloads do not check revocation.
