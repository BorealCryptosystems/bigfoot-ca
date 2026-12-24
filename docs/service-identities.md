# Separate HTTPS identities, enrollment and recovery

Use a matching server and CLI. The commands below use Bash arrays so that a
transport key cannot become the account or subject key by option substitution.
Run them in a private directory with `umask 077`. Use distinct protected password
files for the issuer, provisioner, transport, subject and account. Paths below
are examples. Keep order references and JSON responses in that directory.
Exclude credentials, order URLs and account identifiers from telemetry and shell tracing.
The built-in access logger records ACME paths as `/acme/[redacted]`. It omits
request identifiers, client headers, response fields and error details for
these events. Optional application monitoring reports aggregate ACME timing
and HTTP status without passing request or response objects to the agent.
Apply equivalent controls to any reverse proxy and downstream log collector.

## Bootstrap before requiring mTLS

On a fresh standalone installation, limit the listeners to a private host
until credentials have been issued. The following example uses the native
JWK provisioner for initial enrollment. The ACME listener has its own port.
For a static configuration see the [classical](examples/classic-policy.json)
and [mixed](examples/mixed-policy.json) examples and the
[policy reference](signature-subjects.md). Those example policies refer to
keys and chains you provision separately.

```bash
umask 077
export BIGFOOTPATH="$PWD/authority"
bigfoot ca init --deployment-type=standalone --name=wire \
  --dns=127.0.0.1 --address=127.0.0.1:8443 \
  --acme-address=127.0.0.1:9443 --acme-public-url=https://127.0.0.1:9443 \
  --provisioner=baseline --password-file=issuer.pass \
  --provisioner-password-file=provisioner.pass --acme \
  --remote-management --admin-subject=wire.local
config="$BIGFOOTPATH/config/ca.json"
bigfoot-ca config check --json "$config"
bigfoot-ca "$config" --password-file=issuer.pass
```

Keep the server in a separate terminal. Set the same working directory and
`BIGFOOTPATH` in the enrollment shell. Confirm the root fingerprint out of
band. A successful HTTPS connection alone cannot establish issuer trust.

```bash
export BIGFOOTPATH="$PWD/authority"
serviceRoot="$BIGFOOTPATH/certs/root_ca.crt"
issuerRoot="$serviceRoot"
api=(--ca-url=https://127.0.0.1:8443 --root="$serviceRoot")
enroll=(--issuer=baseline --provisioner-password-file=provisioner.pass)
bigfoot ca certificate transport.local service.crt service.key \
  "${api[@]}" "${enroll[@]}" --ca-root="$issuerRoot" \
  --password-file=transport.pass --expected-eku=clientAuth
transport=(--client-cert=service.crt --client-key=service.key \
  --client-key-password-file=transport.pass)
bigfoot ca health "${api[@]}" "${transport[@]}"
```

Prepare a second authorized recovery identity before enforcing the policy.
Stop the server and merge these settings into the generated configuration,
preserving the existing authorities, addresses, store and unrelated TLS settings.
The group shown requires matching TLS support. Omit `supportedGroups` to use
the documented listener defaults. If a separate HTTPS identity is configured,
`--root` and `--ca-root` can point to different trust anchors.

```json
{
  "requireClientCertificate": true,
  "tls": {
    "minVersion": 1.3,
    "maxVersion": 1.3,
    "supportedGroups": ["SecP256r1MLKEM768"]
  },
  "crl": {
    "enabled": true,
    "generateOnRevoke": true,
    "cacheDuration": "1h",
    "idpURL": "https://127.0.0.1:8443/1.0/crl"
  }
}
```

Check the file again and restart. Repeat the health check with the credential
and confirm refusal without it. Go clients can use `ca.WithNoDefaultIdentity()`
and `ca.WithTransportIdentity(trustedEndpoint, pair)` with local trust roots.
CLI context keys are `client-cert`, `client-key`, optional
`client-key-password-file` and `client-origin` (defaults to `ca-url`).
Select the context for the particular listener. An explicit pair overrides
the context as a unit. A certificate cannot be sent to a URL chosen by an
untrusted token or redirect. For ACME with a second API publication check,
explicitly supply both trusted endpoints and the pair. Omit the password
option for an unencrypted transport key.

## Native certificates and replacement

```bash
bigfoot ca certificate holder.local holder.crt holder.key \
  "${api[@]}" "${enroll[@]}" "${transport[@]}" --ca-root="$issuerRoot" \
  --password-file=holder.pass --expected-eku=serverAuth --expected-eku=clientAuth
bigfoot certificate create peer.local peer.csr peer.key --csr --password-file=peer.pass
bigfoot ca sign peer.csr peer.crt "${api[@]}" "${enroll[@]}" "${transport[@]}" \
  --ca-root="$issuerRoot" --expected-eku=serverAuth
bigfoot ca renew holder.crt holder.key --out=renewed.crt --mtls=false \
  --password-file=holder.pass "${api[@]}" "${transport[@]}"
bigfoot ca rekey renewed.crt holder.key --out-cert=replaced.crt --out-key=replaced.key \
  --ca-root="$issuerRoot" --password-file=holder.pass "${api[@]}" \
  --client-cert=renewed.crt --client-key=holder.key --client-key-password-file=holder.pass
```

Choose the [template](signature-subjects.md) for the intended uses.
The CLI requires server authentication by default on issuance. Repeated
`--expected-eku` values must all be valid on the same certificate path.
The transport credential always authenticates to the HTTPS listener.
For token renewal, `--mtls=false` selects a separate proof by the holder.
Peer-based renewal and rekey require the actual holder as the TLS peer.
Use a new issuance to change the key profile. Keep the old files until the
replacement has passed verification and the consumer has reloaded it.

Use the serial from the verified leaf. Supply the exact leaf-first chain
when requesting a publication check.

```bash
bigfoot certificate inspect replaced.crt
bigfoot ca revoke "$serial" "${api[@]}" "${enroll[@]}" "${transport[@]}" \
  --check-crl --ca-root="$issuerRoot" --target-chain=replaced.crt
```

A recorded decision and publication are separate facts. A missing serial
in one list does not disprove revocation. See [status, CRL verification
and issuer retirement](issuer-retirement.md). The consumer must actively
check revocation. Never reuse a TLS session cache across client identities.
Restart with fresh ticket keys when tightening policy. See the
[listener guide](../certificates/HTTPS_CLIENT_AUTH.md) for ticket behavior.

## ACME orders and interruption

Use an account scoped to the exact directory. Both directory mounts return
canonical links under `/acme`. Keep using the original directory string for
the saved credential. The example uses an HTTP-01 webroot on the host that
controls the requested IP. Only use the loopback address on an isolated host
where the CA can validate it on port 80.

```bash
directory=https://127.0.0.1:9443/acme/acme/directory
acme=(--acme="$directory" --root="$serviceRoot" "${transport[@]}")
account=("${acme[@]}" --acme-account-file=owner.jwe --acme-account-password-file=account.pass)
bigfoot ca certificate 127.0.0.1 leaf.pem leaf.key "${account[@]}" \
  --ca-root="$issuerRoot" --kty=OKP --password-file=leaf.pass \
  --webroot="$webroot" --order-file=leaf.order
bigfoot ca acme account show "${account[@]}"
bigfoot ca acme order list "${account[@]}"
bigfoot ca acme order show "${account[@]}" --order-file=leaf.order >order.json
bigfoot ca acme order retrieve 127.0.0.1 recovered.pem leaf.key "${account[@]}" \
  --order-file=leaf.order --ca-root="$issuerRoot" --kty=OKP \
  --password-file=leaf.pass --order-json
bigfoot ca acme renewal-info --json "${acme[@]}" recovered.pem
```

The example above recovers an initial order. Omit `--previous-certificate`
for that case. For a signed replacement order, use its saved reference,
the subject key for that order and the previous leaf followed by its
issuer chain. In this example the replacement also uses an OKP key and
the same IP address.

```bash
bigfoot ca acme order retrieve 127.0.0.1 replacement.pem replacement.key "${account[@]}" \
  --order-file=replacement.order --previous-certificate=previous-chain.pem \
  --ca-root="$issuerRoot" --kty=OKP --password-file=replacement.pass --order-json
```

The CLI verifies the previous chain, the exact ACME `replaces` identifier
and a shared DNS or IP identifier. The recovered leaf must differ from
its predecessor. A missing predecessor on a replacement, or a predecessor
supplied on an initial order, stops recovery. Keep both references and the
existing certificates intact if verification fails.

For a supplied signed CSR, use that original CSR in place of the subject key
during recovery. Use the [KEM procedure](../cli/docs/ml-kem.md) for an
encrypted KEM key. The retrieval command authenticates reads, checks the
order, chain and local intent and installs the verified certificate. It does
not register an account, solve a challenge, submit an order or finalize one.
A protected reference is required. Without it the outcome remains unknown.
Do not select an order by subject or automatically retry enrollment.

The following are separate administrative actions. Run only the intended
action. For an authorization, save one exact URL from the selected order's
`authorizations` array in a new owner-only file. A deactivation cannot
revoke an issued certificate.

```bash
bigfoot ca acme authorization show "${account[@]}" --authorization-file=authz.ref
bigfoot ca acme authorization deactivate "${account[@]}" --authorization-file=authz.ref
bigfoot ca acme account update "${account[@]}" --contact=mailto:operator@example.test
bigfoot ca acme account rotate-key "${account[@]}" --new-account-file=next.jwe
next=("${acme[@]}" --acme-account-file=next.jwe --acme-account-password-file=account.pass)
bigfoot ca acme account show "${next[@]}"
bigfoot ca acme account deactivate "${next[@]}"
```

Rotation writes and reads back the encrypted replacement before sending one
key-change request. Keep both files after an interrupted response. Use
`account show` separately with each and switch only after a confirmed read.
Do not retry rotation to discover the result. Existing KEM proofs are bound
to their account key generation.

### Interpreting results

The account, authorization and order inspection commands write one JSON
object to standard output on success. Their fields include the resource
URL, status and corresponding contacts, identifiers or links. Order listing
returns `orders`. Signed recovery with `--order-json` reports `status`,
`effect`, `installed` and `serial` on success. ARI with `--json` includes
`available`, `certID` and, when available, `suggestedWindow`, `nextCheck` and
`explanationURL`. An unavailable ARI lookup returns `available: false` and
a nonzero exit status. Local validation errors can occur before any JSON
is produced. Treat diagnostics on standard error separately from stdout.
The integration commands use these process statuses when the corresponding
condition can be established. Other CLI errors retain the generic status.

| Status | Meaning |
| --- | --- |
| 0 | Requested operation completed |
| 1 | Invalid input, local validation or other unclassified error |
| 2 | An authenticated ACME request was explicitly refused |
| 3 | The requested ARI information was unavailable |
| 4 | A key change, account mutation or issuance could not be confirmed |
| 5 | The certificate was verified, but the destination could not be installed |

A nonzero
status never proves that the CA performed no action. If installation failed
after issuance, preserve the key, account and order file and retrieve to a
new destination. Use [offline diagnostics](local-authority-store.md#inspect-offline-acme-proof-of-possession-state)
only under exclusive maintenance.
