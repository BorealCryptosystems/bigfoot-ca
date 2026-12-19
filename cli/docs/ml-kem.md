<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ML-KEM certificate issuance

Bigfoot CA issues ML-KEM-512, ML-KEM-768 and ML-KEM-1024 subject certificates
through its experimental ACME `pop-01` challenge. An ML-KEM key cannot sign a
CSR. Direct `/sign`, CSR and offline issuance do not support these keys. The
certificate's X.509 subject key and KeyUsage follow RFC 9935; the ACME proof
protocol is experimental and does not claim literal conformance to the
current PoP-01 draft.

Configure `acmePoP` at the top level of `ca.json` to enable the protocol:

```json
{
  "acmePoP": {
    "maxActiveOrders": 256,
    "maxActivePerAccount": 128,
    "maxStoredOrderBytes": 32768,
    "sweepBatchSize": 16,
    "sweepIntervalSeconds": 30
  }
}
```

These are example values, not implicit defaults. All five fields are required
when `acmePoP` is present. The global active limit cannot exceed 256; the
limit per account cannot exceed 128. A PoP order can contain at most 128
identifiers, including its PoP identifier. These bounds limit slot scans and
the authorization records of one new order. The account limit is
checked when orders are created and when the CA starts. The product of
`maxActivePerAccount` and `maxStoredOrderBytes` cannot exceed 4 MiB. This
limits the sum of the configured maximum sizes of active PoP order cores for
one account. State, index and proof records are separate and are not covered
by that 4 MiB product; storage drivers have their own transaction limits.
`maxStoredOrderBytes` applies to each stored PoP order core, not to classical
ACME orders. To allow a larger core, reduce the concurrent order count for
the same account. The interval is in
seconds. Expiration is checked on access independently of the periodic sweep.
An exhausted capacity refuses a new PoP order without evicting active proofs.
An active reservation and an unresolved signed incident each use one unit of
the global and account limits; an incident is never evicted by expiration.
The sweep checks a configured batch of slots at each interval and can recover
an abandoned reservation while the CA remains running. A live finalizer keeps
its reservation even if the order expires. If its signing outcome is uncertain,
the reservation or incident remains until that outcome is established.
Changing these settings requires a CA restart; hot reload rejects the change
and keeps the old configuration active. Use one active CA instance for each
local bbolt or Badger database. The source also enables PoP on a validated
PostgreSQL or MySQL schema and coordinates multiple classic CA instances
through durable comparisons and shared generation records. That SQL path
still requires qualification on the real engines before deployment.

`sqlConflictRetries` is an additional positive integer required when PoP is
enabled on a shared PostgreSQL or MySQL store. It bounds retries of the whole
read, decision and write operation after a confirmed transaction comparison
rollback and may be set from 1 to 16. An uncertain COMMIT is never retried automatically. SQL PoP remains
an unqualified source capability; setting this field alone does not establish
safe multi-instance operation. Local stores do not need this field.

The PoP storage format is versioned. A fresh authority writes the
`v2:<count>` capacity, capacity index and generation in one database
transaction. A numeric `slotCapacity` from an earlier format is refused;
there is no in-place upgrade or downgrade path for this first release.
A corrupt trace, index or generation prevents startup when PoP is enabled;
the operator must diagnose and repair the store offline.

Finalization records the exact signed certificate chain before writing it to
the authority store. Recovery compares that chain with the authority store
and can complete the same ACME order without signing a second certificate.
This recovery is available for the local SoftCAS and local certificate store
only. An uncertain result is retained for operator inspection; an expired
order or a deactivated account is not automatically published. The PoP
extension refuses an authority storage configuration whose result cannot be
verified through this local recovery path.

With an ACME provisioner and an account configured, request a certificate:

```sh
bigfoot ca certificate example.test example.crt example.key \
  --kty ML-KEM-768 --provisioner my-acme \
  --password-file key-password.txt \
  --acme-account-file account.jwe \
  --acme-account-password-file account-password.txt \
  --webroot /srv/acme
```

The CLI requires unused certificate and key paths, generates the ML-KEM key,
writes one encrypted PKCS#8 key file, then
creates an ACME order containing the public key and the usual DNS or IP
identifiers. It answers the `pop-01` proof and the identifier's HTTP-01
challenge. The experimental finalization payload is `{"pop":true}` in the
existing ACME finalize route; classical CSR finalization is unchanged.
`--standalone` can be used instead of `--webroot` where its normal
HTTP listener is appropriate. The CLI does not support a DNS-01-only or
device-attestation challenge for this flow. A failed order may leave the
encrypted key file. Preserve it while the order's outcome is uncertain;
after confirming that no certificate was issued, remove it manually or retry
with fresh output paths. The CLI does not overwrite it automatically.

`--acme-account-file` is required for ML-KEM issuance. If it does not exist,
the CLI creates one ACME account and stores its private JWK together with the
directory, origin and account URLs in a single encrypted compact JWE before
placing an order. If it exists, the CLI decrypts it and opens that exact
account by signed POST-as-GET; it never silently registers a replacement.
The JWE uses PBES2-HS256+A128KW with 600,000 PBKDF2-HMAC-SHA256 iterations,
a 16-byte salt and A256GCM content encryption. It is not a keychain or HSM:
the account password and the local JWE remain under the operator's control.
The file is bounded to 38,592 encoded bytes before parsing; each stored URL
may have up to 8,000 bytes. A plain JWK or JSON account file is refused.
The account password is entered twice when creating an account interactively,
or it can be supplied through
`--acme-account-password-file`. On Unix, the account JWE is created with
mode `0600`, and an existing account or password file must deny access to
group and other users.
On Windows, the account file uses the directory's native access controls;
place it in a directory accessible only to the intended account.

Renewal and certificate rekey use **new ACME orders** with fresh PoP and
HTTP-01 authorizations. Renewal keeps the ML-KEM key and writes a new
certificate; rekey generates a different key of the same ML-KEM profile.
Renewal requires `--out` at a new certificate path. Both flows create their
certificate files exclusively when the response arrives; a path that appears
during the ACME exchange is refused without overwriting it.
When the directory advertises ARI, both operations send the previous
certificate's `replaces` identifier and verify it in each order response.
They read and display the suggested window, next check interval and any
validated HTTPS explanation URL while that certificate is valid.
After expiry, they skip the ARI GET and leave admission to the CA while still
sending `replaces`. A failed ARI lookup warns the operator, then the manual
operation continues with the canonical `replaces` identifier. The CA still
enforces possession, account authorization and quotas. The window is advisory
for these manual commands.
Both operations require the original account file, its password, the
leaf-key password, the ACME directory and an issuer root independent of
the service TLS root:

```sh
bigfoot ca renew example.crt example.key --out renewed.crt \
  --acme https://ca.example.test/acme/my-acme/directory \
  --root service-root.crt --ca-root issuer-root.crt \
  --acme-account-file account.jwe \
  --acme-account-password-file account-password.txt \
  --password-file key-password.txt --webroot /srv/acme

bigfoot ca rekey renewed.crt example.key \
  --out-cert rekeyed.crt --out-key rekeyed.key \
  --acme https://ca.example.test/acme/my-acme/directory \
  --root service-root.crt --ca-root issuer-root.crt \
  --acme-account-file account.jwe \
  --acme-account-password-file account-password.txt \
  --password-file key-password.txt --webroot /srv/acme

bigfoot ca revoke --cert rekeyed.crt \
  --acme https://ca.example.test/acme/my-acme/directory \
  --root service-root.crt --acme-account-file account.jwe \
  --acme-account-password-file account-password.txt
```

The account, not the ML-KEM certificate key, signs the ACME revocation
request. The server checks its authorization and rejects a foreign or
deactivated account. Another active account of the same ACME provisioner may
revoke when it holds a current, valid authorization for every DNS or IP name
in the certificate. The authorization must have reached the persisted
`valid` state, as in the normal ACME order polling flow. The server checks a
per-name index and the underlying
authorization record; an absent or stale index denies the request. Validate
the names with the current CA before relying on this route. The optional
serial argument must equal the certificate
being revoked. Direct `/renew`, `/rekey` and certificate-key revocation are
not ML-KEM paths. Daemon mode, external KMS keys, mTLS, post-operation hooks,
process signalling and scheduling flags are not supported by this local
experimental CLI cycle. Rekey requires `--out-cert` and `--out-key` at unused
paths distinct from the existing certificate and key. `--force` never
overwrites an existing ML-KEM private key. An interruption can leave a partial
new pair; keep the previous certificate and key until the new pair is verified.

The lifecycle commands require the saved ACME account credential. If it is
unavailable, issue a new certificate through an account file; a certificate
does not contain the private account key or the account URL.

The password file must differ from the certificate and key paths. On Unix,
the key file is set to mode `0600` on creation. The certificate path receives
the leaf and issuer chain after successful issuance. The password and private
key must be protected by the operator's usual filesystem and backup policy.
Existing certificate or key paths are refused before issuance, including
with `--force`. The containing directory must remain under the operator's
control; these path checks do not prevent a parent directory from being
redirected concurrently.

Deactivating an ACME account prevents further requests and PoP finalization
for that account. If a corrupt PoP index prevents complete proof cleanup,
the account is still deactivated, PoP admission closes, and the operator must
repair the index before PoP can be used again. A residual proof verifier in
that exceptional case cannot authorize issuance. This differs from the
current PoP-01 draft's immediate proof destruction requirement.
