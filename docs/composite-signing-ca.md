<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Operate a composite signing CA

Bigfoot 0.4 uses one active issuer per authority. The issuer signs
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
the intermediate's key. A newly generated root uses the same profile unless you select a different
RFC 10073 profile with `--root-x509-profile`. For example, add
`--root-x509-profile id-MLDSA65-ECDSA-P256-SHA512` to the command
above. The two profiles must work with the same provider. This option
cannot accompany a root import.
To use an existing composite root, pass `--root`, `--key` and
`--key-password-file` to `ca init`. The imported self-signed root can use
another composite profile. Its public key must match the complete encrypted
key. Provide the original protected files in place. Keep the root signing
key offline after initialization.

Each local CA key is one encrypted PKCS#8 object. Do not keep an additional
working copy or use an individual component for any other operation. With
PKCS #11, both signers must be on the same configured KMS instance. The
current PKCS #11 initialization path accepts only profiles with OIDs ending
in .39, .45 or .49. Check the provider's support separately. Mixing a local
key with a KMS key or using two KMS instances is unsupported.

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
A bundle contains the original leaf followed by its immediate issuer.
Checking that direct link does not establish trust or revocation status.

## Authorize subjects

The default rule permits just the issuer's own profile. For example, write
this complete replacement allowlist to `signature.json` to authorize a
different profile and exclude the issuer's own profile.

```json
{"allowedProfiles":["id-MLDSA65-ECDSA-P256-SHA512"]}
```

Before starting this file-managed CA, apply the rule separately to each
intended provisioner.

```sh
cfg="$BIGFOOTPATH/config/ca.json"
bigfoot ca provisioner update --ca-config "$cfg" --signature-policy signature.json example-jwk
bigfoot ca provisioner update --ca-config "$cfg" --signature-policy signature.json acme
bigfoot-ca "$cfg" --password-file ./ca.pass
```

The provisioner field is `signaturePolicy.allowedProfiles`. Use one to
eighteen distinct, exact profile names. A malformed, empty, duplicated or
unavailable selection is rejected. Restrictions on names and usages still
apply. Removing the field restores the issuer-matching rule. Review the
[provisioner administration guide](composite-profiles.md#provisioner-configuration)
before modifying a running CA. A removed profile can prevent renewal of
previously issued subjects.

## Request a certificate

Distribute the public trust anchors through an authenticated channel.
`--root` verifies HTTPS, and `--ca-root` verifies the returned certificate
path. In the example above their source files are
`certs/service_tls.crt` and `certs/root_ca.crt`. Run the following client
commands from a separate private directory with the two trusted public
files. A successful health request checks the connection only. It does
not exercise issuance. A listener requiring client authentication also
needs `--client-cert` and `--client-key` on the health command.

```sh
bigfoot ca health --ca-url https://127.0.0.1:9000 --root service_tls.crt
```

For ACME, select a DNS name under your control and serve the chosen
webroot on HTTP port 80 for that name. Use an existing protected
`leaf.pass` file. The two commands below are alternatives. The first
generates the encrypted key locally. The second takes a complete, signed
PKCS#10 request and does not require the subject's private key.

```sh
directory=https://127.0.0.1:9001/acme/acme/directory
bigfoot ca certificate --acme "$directory" --webroot ./www \
  --root service_tls.crt --ca-root root_ca.crt --password-file leaf.pass \
  --kty id-MLDSA65-ECDSA-P256-SHA512 www.example.org leaf.crt leaf.key
bigfoot ca sign --acme "$directory" --webroot ./www \
  --root service_tls.crt --ca-root root_ca.crt request.csr signed.crt
```

ACME finalization requires the CSR with both signatures. The server derives
the subject algorithm from the request. The client validates the exact public
key and the path to the local signing root. The separate
[KEM enrollment protocol](../cli/docs/ml-kem.md) cannot authorize a
signing CSR. A failed command can leave the encrypted local key on disk.
Preserve it and investigate the order before making another request.

The native JWK path uses `POST /sign` with a signed CSR and a provisioner
token. The CLI commands `ca certificate` and `ca sign` take `--ca-url`
instead of `--acme` for that path. Keep the one-time credential private.
For a native JWK-issued certificate, renewal retains the full key and
rekey replaces **both** components with a fresh key of the same profile.

```sh
bigfoot ca renew --ca-url https://127.0.0.1:9000 \
  --root service_tls.crt --ca-root root_ca.crt --password-file leaf.pass \
  --out renewed.crt native.crt native.key
bigfoot ca rekey --ca-url https://127.0.0.1:9000 \
  --root service_tls.crt --ca-root root_ca.crt --password-file leaf.pass \
  --out-cert replacement.crt --out-key replacement.key renewed.crt native.key
```

`POST /renew` and `POST /rekey` use a composite proof with the old
certificate in `x5c`. Rekey also binds the replacement CSR. The algorithm
must match the certificate's **subject** key. For OID suffixes .39, .40,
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
