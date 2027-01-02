# Enroll and maintain a signature key under a different CA profile

An issuer signs with its configured CA key. The subject proves possession
of the key in its CSR. Configure the [provisioner subject policy](composite-signing-ca.md)
to authorize the exact subject profile before creating a key or an order.
For example, an ML-DSA-44 CA can authorize an Ed25519 leaf. The resulting
leaf has an Ed25519 public key and an ML-DSA-44 certificate signature.

## Inspect and restrict issuance

Run `bigfoot-ca config check --json ca.json` to inspect public policy, or
omit `--json` for a readable report. The command reads local configuration
without starting the CA, opening the database, initializing a key provider,
or signing. A nonzero exit indicates an invalid file or incompatible settings.
A successful check does not verify live keys, template results, storage or
administrative records. See the [classic](examples/classic-policy.json)
and [mixed](examples/mixed-policy.json) examples. Run these commands from
the repository root. The command name is `config check`.

```sh
bigfoot-ca config check docs/examples/classic-policy.json
bigfoot-ca config check --json docs/examples/mixed-policy.json
```

The first file uses the default classic issuer and one ACME provisioner.
On a build with native ML-DSA support its signed CSR choices are RSA, ECDSA,
Ed25519 and the three ML-DSA profiles. It inherits HTTP-01, DNS-01 and
TLS-ALPN-01. The second file uses an ML-DSA-44 issuer and two DNS-01
provisioners. Both admit RSA (3072 or 4096 bits), ECDSA (P-256 or P-384),
Ed25519 and ML-DSA-65 subjects. They omit ML-DSA-44 subjects deliberately.
The `client` template emits `clientAuth`, the `server` template emits
`serverAuth` and both emit `digitalSignature`. ACME grants `issue` and
`revoke` in these examples. No KEM enrollment is enabled.

The files are separate configurations. Use one at a time. Replace the
example DNS name and public URL, supply a root, issuing certificate and
encrypted issuing key for that authority, and reserve its private bbolt
directory. Relative certificate paths are resolved from the process working
directory. For first startup and subsequent restarts, follow the
[local store guide](local-authority-store.md). Neither file provisions DNS,
credentials, TLS client access or a CRL distribution point.

Read `valid` together with `incompatibilities` and `unknowns`. The issuer,
role, listener addresses, client authentication and CRL setting describe
the configuration file. Each provisioner reports the origin of its subject
selection, its available operations and enrollment methods. A
`signaturePolicy` in the report can be a derived default. Do not copy
derived lists back into a file unless you intend to freeze them. The
`limitation` field describes additional adapter constraints. An empty method
list offers no enrollment method. Inspect administrative records separately
on an admin-managed CA. The command never loads those records and cannot
predict the outcome of authentication or of a particular template render.
The maximum configuration size is 36 MiB.

Set the following JSON as `signaturePolicy` on a JWK provisioner, or
save the object in a file for `bigfoot ca provisioner add` or `update`
with `--signature-policy policy.json`.

```json
{
  "allowedProfiles": ["RSA", "ECDSA", "Ed25519"],
  "allowedOperations": ["issue", "renew", "rekey", "revoke"],
  "allowedRSABits": [3072, 4096],
  "allowedECDSACurves": ["P-256", "P-384"],
  "allowedKeyUsages": ["digitalSignature", "keyEncipherment"],
  "allowedExtendedKeyUsages": ["clientAuth"]
}
```

The profile list is required on creation. Other lists are optional.
Use exact RSA modulus lengths in bits and the names P-256, P-384 or
P-521 for standalone ECDSA keys. These settings do not change a composite
profile. The X.509 template determines the actual usages. The requested
KU and EKU restrictions each require a nonempty subset in the final
certificate. An unlimited EKU, unknown purpose or conflicting raw override
is refused. KEM subjects still require exactly keyEncipherment and the
separate PoP settings. Authority constraints, claims, proof and name checks
always apply.

An ACME operation list can select issue and revoke only. Every new
order is an issuance, including any replacement order. A local renewal
preference cannot prove a connection to an earlier certificate. Explicit
lists replace defaults, empty and duplicate entries are invalid. Omitted
fields in a CLI update preserve the current values. Inspect the result with
`bigfoot ca provisioner list`. Use `update --disable-signature-policy` to
remove the entire restriction and restore the defaults. Use `remove` to
delete the provisioner. With `--ca-config ca.json` these commands use
the local file. Ensure the server reloads the validated file.

The administrative API retains the existing revision and explicit disable
contract. Each new optional restriction has a presence-preserving wrapper,
for example `"allowedOperations":{"values":["issue"]}` inside
`signaturePolicy`. A stale revision or omission of an existing restriction
on replacement is a conflict. Read the current configuration before retrying.

## Select a certificate group

A managed X.509 authority applies the current certificate group policy
in addition to the provisioner's grants and the issuer's lifecycle and
key restrictions. The administrative group belongs to the certificate
within that authority. Two leaves for the same subject, even with the same
public key, can have different policies. Use the SHA-256 digest of the
complete DER certificate to distinguish them.

For initial online JWK issuance, `ca certificate`, `ca sign` and `ca token`
accept one `--population` with the exact group name. Names are case
sensitive UTF-8, up to 256 bytes, without leading or trailing whitespace,
control characters or the replacement character. UUIDs are reserved
for stable internal identifiers. `default` identifies
the default group. `all` is reserved for authorization bindings. Omitting
the option keeps the authority's default selection. This option has a
different purpose from `ca issuer plan --population`, which configures a
provisioner binding.

```sh
bigfoot ca certificate --ca-url "$CA_URL" --root service.pem \
  --ca-root classic.pem --provisioner "$JWK" --population moving \
  --provisioner-password-file provisioner.pass --password-file leaf.pass \
  --kty EC same.example old.crt old.key
```

The service verifies the JWK signature, the group name, any requested
issuer generation and the SHA-256 confirmation of the exact CSR DER.
With a separate token, specify the same group and generation choices on
both commands and bind the token using `--cnf-file` or `--cnf`.
For `POST /sign`, include the exact `population` string in the JSON body
and in the signed token, with `cnf.x5rt#S256` in the token. The SDK uses
`api.SignRequest.Population` (a string pointer, nil when omitted) with
`SignWithContext`, `SignCompositeWithLimit` or `SignSLHWithLimit`.
Callers embedding the authority use `SignRoutedWithPopulation` with nil
or a single name. A policy can select another authorized generation when
none was requested. A contradictory explicit generation is refused.
Omit caller-controlled template data and validity overrides when selecting
a population. They are outside the CSR confirmation, including when the
provisioner has one fixed issuer.

Renewal and rekey use the stored predecessor and current membership.
A holder cannot pick another group in either request. Each operation
checks its own permission at the time of use. The new validity ends at
the earliest applicable limit. An approved return after remediation can
shorten it further and applies only to a compliant rekey. The previous
certificate retains its own validity, revocation state and original issuer.

For online native lifecycle commands, supply `--ca-root` for the old
chain. A managed response must verify under that signing anchor unless
you explicitly pin another one with `--successor-ca-root`. The latter
option applies to single-run native signing-key operations only, excluding
composite proofs, SLH proofs and ML-KEM enrollment. `--root` independently
authenticates the HTTPS server. Use the next commands as **alternatives**.
The first preserves the public key. The second requests a new ML-DSA-65
key and requires an active rekey grant.

```sh
bigfoot ca renew --ca-url "$CA_URL" --root service.pem --ca-root classic.pem \
  --successor-ca-root pq.pem --password-file leaf.pass --out renewed.crt old.crt old.key

bigfoot ca rekey --ca-url "$CA_URL" --root service.pem --ca-root classic.pem \
  --successor-ca-root pq.pem --password-file leaf.pass --kty ML-DSA-65 \
  --out-cert new.crt --out-key new.key old.crt old.key
```

For native policy refusals, inspect the optional JSON `code` and
`message` (SDK `errs.Error.Code` and `Message()`). An unknown or
unauthorized group returns `GROUP_UNKNOWN`. A rejected key can return
`SUBJECT_ALGORITHM_DENIED` or `REKEY_REQUIRED`. The latter never starts a
rekey. `NO_ACTIVE_WINDOW` and `OPERATION_DENIED` describe a missing grant
at this instant. A reported profile or future UTC boundary is guidance,
not permission to sign or retry. When an issuance ID accompanies an
uncertain result, preserve the key and resolve that issuance before taking
any further action.

ACME orders keep their server-selected assignment and authenticated
account. The ACME payload does not accept a group name. The current policy
also applies at finalization. A change may prevent a pending order from
being signed. The `replaces` link alone does not grant issuance rights.

## Renewal overrides

A provisioner inherits the authority's `disableRenewal` setting when the
claim is absent. An explicit `true` disables renewal. An explicit `false`
clears that prohibition for the provisioner, subject to the remaining
operation, proof and authorization checks. To restore inheritance on a
local provisioner named `proof`, run

```sh
bigfoot ca provisioner update --ca-config ca.json --reset-disable-renewal proof
bigfoot ca provisioner list --ca-config ca.json
```

Reload the validated file after a local edit. For an administered CA, use
the same update flag with your administrator credentials and omit
`--ca-config`. Omitting both flags preserves the current override.
`--disable-renewal=true` and `--disable-renewal=false` set explicit values.
Do not combine either with `--reset-disable-renewal` or pass
`--reset-disable-renewal=false`. Reset removes only this claim. An inherited
setting that conflicts with an explicit renewal or rekey policy causes
the entire update to fail without changing the stored configuration.

For an administrative API or SDK replacement, read the current provisioner
and preserve its revision and unrelated claims. Omit `claims.disableRenewal`
to inherit, or send the explicit boolean. In Go, use a nil
`Claims.DisableRenewal` pointer for inheritance. Check the stored value
and effective policy after the update.

## Provisioner and recovery boundaries

| Provisioner | Authorization and limits |
|---|---|
| JWK | Signed request for issuance, holder proof for renewal and rekey, explicit revocation authorization. The operations list restricts these grants. |
| ACME | Signed CSR order or explicitly enabled KEM PoP. A replacement order also consumes `issue`. Use the ACME revocation endpoint with its required proof. |
| OIDC, Kubernetes service accounts, AWS, Azure, GCP, Nebula and X5C | Native CSR issuance with a verified adapter credential. With an ML-DSA issuer and no explicit policy, the subject defaults to that issuer's ML-DSA profile. An explicit `signaturePolicy` replaces this default. |
| X5C with SLH-DSA | A dedicated verified X5C proof and the active provisioner are required. |
| SCEP | Uses a separate CMS response. The post-quantum X.509 request path cannot supply that response. |
| SSHPOP | SSH possession cannot authorize an X.509 request. |

For example, a native adapter using an ML-DSA-44 issuer can explicitly
allow ECDSA subjects alone. The issuer still signs with ML-DSA-44.
To admit ML-DSA-44 subjects as well, list both profiles. This selection
does not add proof mechanisms. Native adapters cannot accept composite
subject proofs, and a native SLH-DSA subject requires the dedicated X5C
path. A profile list cannot supply a missing SCEP response mechanism.

The active instance and its authenticated properties matter. A matching
name or key type alone cannot authorize a request. A service account
credential can be verified offline using configured Kubernetes public keys.
A live identity service can impose additional restrictions. Cloud and Nebula
credentials do not, by themselves, authorize the provisioner revocation
method. Renewal also depends on the effective renewal claims. Check
`operations` for the effective policy and `methods` for enrollment.

The dedicated RA verifier belongs to the configured authority and the
reserved RA issuance path. It cannot authorize ordinary issuance by name.
MTC requests require their designated submission engine. Neither role grants
a new public method on an ordinary provisioner.

For [KEM enrollment](../cli/docs/ml-kem.md), use an ACME provisioner and the
explicit `acme-pop-01` method, cryptographic proof and no fallback. The
allowlist can contain the three ML-KEM and twelve composite KEM profiles
supported by the build. It is distinct from the signature profile list. The
server must be able to reserve a serial, bind the issuer, retain signed DER
and read back the same bytes. Bigfoot checks its supported authority store
and software issuer before signing. An external administrator that stores
certificate chains independently does not supply this recovery contract.
Keep unresolved commitments and use the [recovery procedure](local-authority-store.md#suspending-and-restoring-a-local-authority)
after a restoration.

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

X5C uses a separate grant. A classical, ML-DSA, SLH-DSA or composite issuer can accept an
SLH-DSA subject through the [signed X5C v1 request](../cli/docs/slh-dsa.md)
with a current X5C provisioner, trusted authentication chain and valid
proof of the requested operation. Configure `authority.slhProof.enabled`
and a stable `authority.authorityId` before using v1 with a classical,
ML-DSA or composite issuer. X5C supports `signaturePolicy`, including subject
and operation restrictions. ML-DSA and composite issuers require an explicit
SLH subject list for this path. The X5C name, validity and request checks
still apply. In a managed issuer registry, X5C requires a fixed issuer
binding; neither a v1 proof nor an ordinary X5C token can select an alternate
generation. An ordinary X5C token can authorize a classical or ML-DSA CSR,
but cannot replace the dedicated proof for an SLH subject. Composite subject
proofs are not supported by the X5C adapter.

OIDC, AWS, GCP, Azure, Kubernetes service account, Nebula, SCEP and SSHPOP
provisioners do not authorize an SLH-DSA subject on this signing path.
A missing, disabled or stale provisioner also fails this check.

## Choose the expected use of the issued leaf

The HTTPS peer must authenticate its own server identity and DNS name.
`--expected-eku` applies separately to the certificate being requested or
verified. It cannot change the provisioner's template or grant permission.
The following two provisioner `options.x509` objects illustrate separate
client and server policies. Use one on each provisioner. The embedded
template is a string.

```json
{
  "template": "{\"subject\": {{ toJson .Subject }}, \"sans\": {{ toJson .SANs }}, \"keyUsage\":[\"digitalSignature\"], \"extKeyUsage\":[\"clientAuth\"]}"
}
```

```json
{
  "template": "{\"subject\": {{ toJson .Subject }}, \"sans\": {{ toJson .SANs }}, \"keyUsage\":[\"digitalSignature\"], \"extKeyUsage\":[\"serverAuth\"]}"
}
```

Choose the corresponding ACME directory. For example, to obtain a client
certificate and verify its local bundle, use a private directory with new
output names and the appropriate signing root.

```sh
bigfoot ca certificate --acme "$CLIENT_DIRECTORY" --webroot "$WEBROOT" \
  --expected-eku clientAuth --root service.pem --ca-root signing.pem \
  --acme-account-file client.jwe --acme-account-password-file account.pass \
  --kty OKP --curve Ed25519 --password-file leaf.pass \
  client.example.org client.pem client.key
bigfoot certificate verify --expected-eku clientAuth --roots signing.pem client.pem
```

For a server, use its provisioner's directory and `--expected-eku serverAuth`.
For a service that needs both roles, include both values in the provisioner
template and require both on the same path.

```sh
bigfoot ca sign --acme "$DUAL_DIRECTORY" --webroot "$WEBROOT" \
  --root service.pem --ca-root signing.pem \
  --acme-account-file dual.jwe --acme-account-password-file account.pass \
  --expected-eku clientAuth --expected-eku serverAuth service.csr service.pem.crt
```

* `ca certificate`, `ca sign` and `certificate verify` default to
  `serverAuth`. Each repeated value is required, including through restricted
  intermediates. An explicit host check also requires `serverAuth`.
* `ca renew` and `ca rekey` preserve the previous signing certificate's
  usages. An explicit requirement absent from that certificate is rejected.
  If it has no EKU extension, the default context is `serverAuth`.
* Other supported signing purposes are `codeSigning`, `emailProtection`,
  `timeStamping` and `ocspSigning`. Duplicate, unknown and wildcard values
  are refused. A signed CSR's explicit key usages must remain unchanged.
  KEM enrollment uses its own proof and key-usage rules.
* After issuance, validation can fail before installation. Keep the protected
  order reference, account and subject key. After an installation error,
  inspect the destination before taking further action. Never create a new
  order to recover a previously issued certificate. An unknown result
  cannot establish that issuance did not occur.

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

For online native issuance without `--ca-root`, specify `--token` or use
a separate `--provisioner-password-file` alongside `--password-file` to
protect the generated subject key. Without either of these disambiguating
options, a lone `--password-file` continues to supply the provisioner
password on the historical unpinned path. The resulting key on that path
is unencrypted. Use a signing anchor and a distinct password for each role.

Rekey requires a fresh key. The default preserves the subject profile,
including the curve or RSA modulus size. Online native rekey with a
signing anchor can request a different key explicitly when the group
policy and issuer permit it. For a composite subject both components
change. Supplying `--password-file` at rekey protects the new local key.

Use single-run rekey unless using the local-key SLH proof loop with a
non-composite issuer. The ordinary renewal daemon retains its key. Its
schedule is unsuitable for a two-file key replacement, so the CLI rejects
`ca rekey --daemon` on that path before requesting a certificate.

## ACME identity validation

For ACME issuance with `ca certificate` or `ca sign` and for KEM
`ca renew` and `ca rekey`, select `--acme-challenge` independently of
the subject key. Every requested DNS name or IP address must be authorized.
Use ASCII DNS names without a trailing dot and quote wildcard names in
the shell. These options are unavailable during read-only order recovery.

| Selection | Operator action |
| --- | --- |
| `auto` (default) | Select the first compatible method offered by the CA in preference order HTTP, TLS-ALPN, DNS. An explicit webroot or HTTP listen address selects HTTP. A TLS-ALPN listen address selects TLS-ALPN. |
| `http-01` | Serve `/.well-known/acme-challenge/` from `--webroot`, or allow the CLI to listen on TCP port 80. `--http-listen` changes the local binding behind a proxy. |
| `dns-01` | Publish the exact TXT name and value printed by the CLI. Wait until visible to the CA, type `yes` and press Enter. Remove only that value after validation. No DNS provider account is needed by the CLI. |
| `tls-alpn-01` | Allow the CLI to listen on TCP port 443. Use `--tls-alpn-listen=127.0.0.1:8443` behind a TCP forwarder. Pass through TLS without terminating it. |

Wildcards require DNS-01. IP addresses require HTTP-01 or TLS-ALPN-01.
With `--standalone` only the two listener methods are eligible. An explicit
method never falls back. The CLI uses the account key for challenge binding,
an ephemeral certificate for TLS-ALPN and a separate subject key. A KEM
order still requires its own cryptographic proof of possession. If a
challenge fails, retain the order reference and inspect the order before
starting any new operation.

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
