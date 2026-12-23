# Enroll and maintain a signature key under a different CA profile

An issuer signs with its configured CA key. The subject proves possession
of the key in its CSR. Configure the [provisioner subject policy](composite-signing-ca.md)
to authorize the exact subject profile before creating a key or an order.
For example, an ML-DSA-44 CA can authorize an Ed25519 leaf. The resulting
leaf has an Ed25519 public key and an ML-DSA-44 certificate signature.

## Select an enrollment method for an SLH-DSA subject

The following defaults apply when the selected provisioner has no
`signaturePolicy`. They apply to both Pure and HashSLH-DSA subjects.

| Signing CA | JWK one-time token on `/sign` | ACME order with a signed CSR |
|---|---|---|
| Classical or ML-DSA | SLH-DSA subjects are allowed | An explicit subject list is required |
| SLH-DSA | Other SLH-DSA profiles are allowed | Only the exact issuer profile is allowed, including Pure or Hash mode |
| RFC 10073 composite | An explicit subject list is required | An explicit subject list is required |

For example, to permit only a Pure SHA2-128f subject, add the following
member to the chosen JWK or ACME provisioner in `authority.provisioners`.

```json
{
  "signaturePolicy": {
    "allowedProfiles": ["SLH-DSA-SHA2-128f"]
  }
}
```

An explicit list replaces all subject defaults for that provisioner.
It grants no exception to the checks on the CSR, identifiers, account,
authorization or issuer. An ACME provisioner must finalize an authorized
order, even for a subject on its allowlist. Use a new ACME order for
replacement. A direct renewal proof cannot substitute for an order.

X5C uses a separate grant. A classical or SLH-DSA issuer can accept an
SLH-DSA subject through the [signed X5C v1 request](../cli/docs/slh-dsa.md)
with a current X5C provisioner, trusted authentication chain and valid
proof of the requested operation. Configure the v1 service on a classical
issuer before use. The X5C name, validity and request checks still apply.
X5C has no `signaturePolicy` field. The v1 proof cannot select an alternate
issuer or override the issuer's provisioner restrictions.

OIDC, AWS, GCP, Azure, Kubernetes service account, Nebula, SCEP and SSHPOP
provisioners do not authorize an SLH-DSA subject on this signing path.
A missing, disabled or stale provisioner also fails this check.

## Authenticate the service and validate the chain

Use `--root` for the HTTPS trust bundle and `--ca-root` for the signing
trust anchor, a single PEM certificate. Obtain both through an authenticated
channel. They may be different when the service uses a separate TLS identity.
Use new output paths in a private directory. For a generated key, supply a
nonempty local password file with restrictive permissions. Direct pinned
signing requires online mode. The CLI will not install a mixed classical
and ML-DSA path, an SLH path or an RFC 10073 path through the unpinned
native command. A CA may already have signed before this refusal. Select
the correct signing anchor before submitting a request.

Select `--kty=OKP --curve=Ed25519`, `--kty=EC --curve=P-256`, `--kty=RSA --size=3072`,
or a literal profile such as `--kty=ML-DSA-65` or `--kty=SLH-DSA-SHA2-128f`.
A supplied PEM certificate request already determines the subject key.

For JWK enrollment, select a provisioner configured for the requested key.
Use a fresh authorization for every independent request. Where a supplied SLH
CSR requires an explicit JWK token, protect the token from logs, history and
other users. The CLI also accepts that CSR through the ACME workflow below.

```sh
bigfoot ca certificate --ca-url "$CA_URL" --provisioner "$JWK_NAME" \
  --root service.pem --ca-root signing.pem --password-file leaf.pass \
  --kty=OKP --curve=Ed25519 host.example.org leaf.pem leaf.key
```

The pinned path validates the returned chain against the signing anchor and
checks the public key and requested identity before saving the certificate.
This validation alone does not establish current revocation status.

## Use an ACME account for a signed request

Choose an account password separate from the subject key password. Use the
same encrypted account file and the same ACME directory for later orders.
The example assumes the webroot serves HTTP-01 challenges at the requested
name. Each successful command below places a separate order.

```sh
bigfoot ca certificate --acme "$DIRECTORY" --webroot "$WEBROOT" \
  --root service.pem --ca-root signing.pem --password-file leaf.pass \
  --acme-account-file account.jwe --acme-account-password-file account.pass \
  --kty=ML-DSA-65 host.example.org acme.pem acme.key
bigfoot ca sign --acme "$DIRECTORY" --webroot "$WEBROOT" \
  --root service.pem --ca-root signing.pem \
  --acme-account-file account.jwe --acme-account-password-file account.pass \
  request.csr signed.pem
```

Protect the account file, the subject key and the order location. The CLI
keeps the location in `<certificate-output>.order` by default. A failed
download or local write can follow successful issuance. Check the recorded
order before starting another one. An ACME renewal uses a new order under
the account and its current authorization policy.

## Renew or replace a JWK-enrolled key under a composite CA

For a non-composite subject signed by an RFC 10073 CA, configure a stable
`authority.authorityId` and set `authority.slhProof.enabled` to `true`. Use a
persistent store supported by the proof replay checks, such as bbolt.
The same v1 application protocol is selected automatically for an SLH issuer.
For an SLH leaf under a classical or ML-DSA issuer, enable it explicitly.
The HTTPS service identity remains separate from the old leaf key.

Use the configured logical authority ID and the actual authorizing
provisioner ID. The latter may differ from the display name. Present the
leaf first and its issuers in order. The old subject key signs the operation,
authority, provisioner, certificate reference and request data. The server
checks the proof, replay state, recorded certificate, revocation, active
issuer and current policy. This grant applies to renewal or rekey only.

```sh
bigfoot ca renew --ca-url "$CA_URL" --root service.pem --ca-root signing.pem \
  --authority-id "$AUTHORITY_ID" --provisioner-id "$PROVISIONER_ID" \
  --password-file leaf.pass --out renewed.pem leaf.pem leaf.key
bigfoot ca rekey --ca-url "$CA_URL" --root service.pem --ca-root signing.pem \
  --authority-id "$AUTHORITY_ID" --provisioner-id "$PROVISIONER_ID" \
  --password-file leaf.pass --out-cert next.pem --out-key next.key \
  renewed.pem leaf.key
```

Renewal keeps the public key. Rekey under a composite issuer preserves its
profile and proves possession of a new key. Use online, single-run mode
and new output paths. The CLI saves and reopens a newly generated encrypted
key before sending the rekey request. If using an existing replacement key,
pass `--private-key` instead of `--out-key`. On a lost response, retain the
old pair and the new key. If the verified chain could not be installed, check
the reported recovery path before any further operation.

For a classical subject signed by ML-DSA or an ML-DSA subject signed by
a classical issuer, supply the leaf and its issuer in the certificate
bundle and pass both trust options. Native pinned rekey uses single-run
mode. Renew and rekey verify the issuer, a fresh serial, the original
subject, SAN and usages as well as the expected public key. The two files
cannot be installed atomically. If replacing a key in place, check both
files and the reported encrypted replacement before restarting a client.

The SDK methods `RenewWithSLHProofV1` and `RekeyWithSLHProofV1` take a
context, a signed request body and positive request and response limits
in bytes. CLI options prefixed with `--slh-proof-` apply to this v1 path
even when the subject is a conventional key. Use the [composite holder
workflow](composite-signing-ca.md) when the subject key itself is composite.
