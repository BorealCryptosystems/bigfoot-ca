<!-- Copyright 2026 BorealCryptosystems -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# KEM certificates with ACME proof of possession

Bigfoot CA 0.4.0 uses a new enrollment and storage baseline. Start with a
fresh authority and a client built from the same release. No previous orders
or storage formats are imported. The experimental protocol follows
[draft-ietf-acme-pop-01](https://www.ietf.org/archive/id/draft-ietf-acme-pop-01.html).
One directory serves signature CSRs and KEM orders on each enabled provisioner.

The subject may use ML-KEM-512, ML-KEM-768, ML-KEM-1024 or one of the
[12 composite KEM profiles](../../docs/composite-profiles.md). Use
`bigfoot capabilities` to inspect the installed build. An issuer signs
the certificate using its own configured X.509 profile. The holder proves
possession through ACME. KEM keys cannot sign CSRs or use the native
`/sign`, CMP or offline enrollment paths. Every KEM leaf must explicitly
carry only `keyEncipherment` in Key Usage.

## Configure a new authority

Merge the following fields into the existing CA configuration. Assign a fresh
canonical nonzero UUID to this authority and keep it stable. Replace the example
UUID. Keep your issuer, existing provisioners and listener settings. The
example allows one simple and one composite subject. Select only profiles
supported by the server and clients.

```json
{
  "authority": {
    "authorityId": "b3da6988-c37a-4142-933a-0ea19f9029a3",
    "provisioners": [
      {
        "type": "ACME",
        "name": "my-acme",
        "kemEnrollment": {
          "allowedMethods": ["acme-pop-01"],
          "defaultMethod": "acme-pop-01",
          "requireCryptographicProof": true
        },
        "kemPolicy": {
          "allowedProfiles": ["ML-KEM-768", "id-MLKEM768-X25519-SHA3-256"],
          "requireCompositeSubject": false,
          "requireCompositeIssuer": false,
          "allowAlgorithmFallback": false
        }
      }
    ]
  },
  "acmePoP": {
    "maxActiveOrders": 256,
    "maxActivePerAccount": 128,
    "maxStoredOrderBytes": 32768,
    "sweepBatchSize": 16,
    "sweepIntervalSeconds": 30
  }
}
```

For bbolt or Badger, start once with
`bigfoot-ca ca.json --initialize-kem-store` on an empty, reserved database.
Use the normal key password options. The generic [local store initializer](../../docs/local-authority-store.md) can also initialize PoP. Select only one flag. Subsequent starts must omit the flag.
For PostgreSQL and MySQL use the [offline SQL initializer](../../certificates/SQL.md)
with the same configuration. The role, quota index and schema identifier
`bigfoot-kem-1` are published in one transaction. A missing, foreign or
partial store blocks startup. Never initialize a replacement over a failed
or restored store.

Both provisioner sections must be present to permit enrollment. Use
`requireCompositeSubject` with only composite names to require both
components. `requireCompositeIssuer` independently restricts the authority.
Algorithm fallback is prohibited. See the
[administration guide](../../docs/composite-profiles.md) for policy updates.

The configuration above gives example limits. All five fields are required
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
An active reservation and an unresolved incident each consume one unit of
the global and account limits. The sweep checks a configured batch of slots
at each interval. An expired reservation can be invalidated before signing
is claimed. After a signing claim, expiration does not resolve the effect
or release capacity. If the order becomes invalid, the incident is retained
for independent reconciliation.
Changing these settings requires a CA restart; hot reload rejects the change
and keeps the old configuration active. Use one active CA instance for each
local bbolt or Badger database. The source also enables PoP on a validated
PostgreSQL or MySQL schema and coordinates multiple classic CA instances
through durable comparisons and shared generation records. Test concurrent
writers and restoration on the target deployment before enabling that mode.

`sqlConflictRetries` is an additional positive integer required when PoP is
enabled on a shared PostgreSQL or MySQL store. It bounds retries of the whole
read, decision and write operation after a confirmed transaction comparison
rollback and may be set from 1 to 16. An uncertain COMMIT is never retried
automatically. The setting alone does not establish safe multi-instance
operation. Local stores do not need this field.

## Recovery and storage

When restoring a snapshot, stop all affected writers, sweepers, CRL publishers
and SQL instances before opening the copy. Keep the entire CA offline if the
scope of loss is uncertain. Inspect an isolated copy and reconcile issued
serials, outstanding operations, revocations, CRL counters and issuer
identities against preserved evidence. A consistent database cannot by
itself prove freshness. Do not restart HTTP services or issue a replacement
until continuity has been established. A missing order never proves that no
signature occurred. An ordinary restart with consistent storage isolates
unresolved operations without suspending unrelated work.

Finalization records the exact signed certificate chain before writing it to
the authority store. Recovery compares that chain with the authority store
and may complete an eligible ACME order without signing a second certificate.
The issuer must be SoftCAS with an authority database that supports exact
read-back. Invalid orders are never reopened. The separate
[offline diagnosis and repair tool](../../certificates/ACME_ACCOUNT_ORDERS.md#kem-recovery-and-offline-diagnosis)
is restricted to local bbolt and Badger stores.

With an ACME provisioner and an account configured, request a certificate:

```sh
bigfoot ca certificate example.test example.crt example.key \
  --kty ML-KEM-768 --provisioner my-acme --kem-enrollment acme-pop-01 \
  --acme https://ca.example.test/acme/my-acme/directory \
  --root service-root.crt --ca-root issuer-root.crt --order-file example.order \
  --password-file key-password.txt \
  --acme-account-file account.jwe \
  --acme-account-password-file account-password.txt \
  --webroot /srv/acme
```

The CLI requires unused certificate and key paths, generates the ML-KEM key,
writes one encrypted PKCS#8 key file, then
creates an ACME order containing the public key and the usual DNS or IP
identifiers. The CLI completes the identity challenges and independently
answers the key possession challenge. PoP finalization sends the empty JSON object `{}`. The server
rejects `{"pop":true}` and CSRs for ready PoP orders. Signature orders
still require a signed CSR.

For a new certificate, `--not-before` and `--not-after` set the requested
ACME validity interval, subject to issuer policy. Use RFC 3339 timestamps
or durations relative to the CLI clock. The certificate must already be
valid when the CLI verifies it. An explicit `--root` selects the service
trust bundle. Use `--ca-root` separately to verify the signing chain.
Choose either `--acme` or a CA URL with its provisioner. The client rejects
irrelevant flags, including `--force`, template data, attestation options
and external signing keys. Contact and account algorithm options apply
only when creating the account.

See [ACME identity validation](../../docs/signature-subjects.md#acme-identity-validation)
for standalone HTTP, webroot, manual DNS and TLS-ALPN. Device attestation
cannot replace the KEM proof. Use `--acme-challenge=dns-01` for a quoted
wildcard, or `--acme-challenge=tls-alpn-01` for a DNS name or IP when
port 443 is forwarded to the CLI. Do not combine those choices with
`--webroot`. A KEM key uses key encipherment only. `--expected-eku`
is for signing subjects and is rejected for KEM orders. A failed order may leave the
encrypted key file. Preserve it and the order reference while the outcome
is uncertain. Use the read-only command below. Never create another order
to resolve uncertainty.

## Retrieve a result after interruption

The CLI saves the verified order URL privately before completing the proof.
The default path is the new certificate path with `.order` appended. Use
`--order-file` to choose a different unused path. Protect the directory.
The client reads the order at most ten times while waiting for readiness
and at most ten times after finalization, spacing reads a second apart.
Each HTTP request has its own timeout. Only order reads can repeat. The
client sends at most one finalization. After an interruption, the diagnostic
identifies the last confirmed stage and the reference file when available.
The reference file contains the private URL. Keep the file and the
matching encrypted key until the outcome has been verified.
If no URL was received, preserve the key and consult the operator. Never
reconstruct the original request or repeat issuance to learn its outcome.

```sh
bigfoot ca certificate example.test recovered.crt example.key \
  --retrieve-order --order-file example.order --kty ML-KEM-768 \
  --provisioner my-acme --acme https://ca.example.test/acme/my-acme/directory \
  --root service-root.crt --ca-root issuer-root.crt \
  --acme-account-file account.jwe --acme-account-password-file account-password.txt \
  --password-file key-password.txt
```

For a replacement supply `--previous-certificate` with the previous leaf
and use the key for the requested result. Repeat the original SANs. This
mode reads the order and its certificate using the existing account. It
cannot create, prove, finalize or revoke an order. Only a verified result
can be installed. An identical installed chain is accepted. A different
chain is never overwritten. Add `--order-json` for structured output.
The protected order reference file must contain only the original order URL,
optionally followed by a line ending. On Unix, restrict the order and
encrypted key files to their owner. Use a private output directory. The
command reads the directory and obtains nonces, then sends a signed
POST-as-GET to the approved order. It can read a certificate only for a
valid order and only at the certificate URL for that exact Bigfoot order.
It never follows redirects. It does not list orders or search by subject.

The result separates the ACME status from the PKI effect. The local
`reference` is the SHA-256 digest of the validated URL in hexadecimal.
Keep the URL private. A complete installation reports `effect` as `issued`.
An incomplete observation exits with a nonzero code and reports
`Issuance outcome unknown` or JSON `"effect":"unknown"`. The optional
`status` is the authenticated ACME state. A recognized error code such as
`badPoP` appears in `problem`. Even an invalid order with this error is
only a snapshot. It cannot establish the history of a signer call. If the
account is denied or the order is unavailable, there is no status to report.
Do not use a lookup failure as authorization to retry. Keep all network
clients disconnected from a store suspended for restoration.

## Protect the account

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
identity authorizations. Renewal keeps the ML-KEM key and writes a new
certificate. Rekey generates a different key of the same ML-KEM profile.
The CLI selects this flow by the subject key even when the issuing CA uses
a composite signature. It verifies the previous leaf and issuer chain
against `--ca-root` at the leaf's start of validity before opening its key.
Use the full certificate bundle and one encrypted PKCS#8 file restricted
to its owner on Unix. The key must match the leaf. The new chain is
verified against the same trust bundle at the current time. Key-selection
flags such as `--kty`, `--curve` and `--size` are refused for replacements.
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
  --root service-root.crt --ca-root issuer-root.crt \
  --acme-account-file account.jwe \
  --acme-account-password-file account-password.txt
```

The account key signs the ACME revocation request. The client verifies the
target against `--ca-root`. An expired leaf can still be a revocation target.
The complete path must verify at the signed expiry time, and every CA on that
path must also be valid now. A future leaf is refused. This exception is
limited to selecting a revocation target. Authentication and replacement
have their own checks.

Add `--check-crl --ca-url https://ca.example.test`
to check the serial in a current, signed CRL from the API listener. The
selected HTTPS root must cover both endpoints. A successful revocation
and its CRL publication are reported separately. An absent serial or an
unavailable CRL leaves publication unconfirmed. Do not repeat revocation
to refresh that observation. Use [scoped status and CRL inspection](../../docs/issuer-retirement.md#read-the-decision-and-the-publication-separately)
for an independent read. See the [server guide](../../certificates/ACME_ACCOUNT_ORDERS.md). The server checks its authorization and rejects a foreign or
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
unavailable, stop and contact the operator. A certificate does not contain
the private account key or the account URL.

The password file must differ from the certificate and key paths. On Unix,
the key file is set to mode `0600` on creation. The certificate path receives
the leaf and issuer chain after successful issuance. The password and private
key must be protected by the operator's usual filesystem and backup policy.
Existing certificate or key paths are refused before issuance, including
with `--force`. The containing directory must remain under the operator's
control; these path checks do not prevent a parent directory from being
redirected concurrently.

Deactivation first commits the inactive account status. This prevents
authenticated reads and new signing claims even if cleanup is interrupted.
The service then reconciles the account’s active orders and removes unused
proof verifiers. A crash or damaged index can interrupt this cleanup. The
inactive account still cannot use a residual verifier. A failed cleanup
closes PoP admission on the affected adapter. Stop writers and investigate
the store before resuming service. A signature already claimed may have
taken effect. Its incident remains subject to reconciliation, and account
deactivation does not revoke any previously issued certificate. See the
[server recovery rules](../../certificates/ACME_ACCOUNT_ORDERS.md#kem-recovery-and-offline-diagnosis).
