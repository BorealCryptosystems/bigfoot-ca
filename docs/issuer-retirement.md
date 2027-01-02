# Retire a composite issuer and continue revocation

Bigfoot CA 0.4.0 supports a planned, operator-controlled change of the entire CA
key pair. Each running authority has one issuer. The outgoing service can
continue to revoke certificates and publish its CRL under its original URL.
This procedure applies to a composite CA created on the 0.4.0 storage baseline.
It does not import orders, records or keys from earlier versions.

## Prerequisites

* Use a separate protected configuration, database and service URL for the
  successor. Keep access to the previous generation's original revocation
  service, authorization records, ACME accounts and CRL distribution point.
  The original and new scopes must never share a CRL URL.
* Generate two new components as a pair. Keep each local CA key in its
  original single encrypted composite PKCS#8 file. Never copy components,
  mix backends or rotate only one component. A configured KMS must support
  the exact profile and both components on the same manager.
* Publish a signed CRL with `crl.enabled` and `crl.generateOnRevoke` enabled.
  Set `crl.idpURL` to the stable public distribution URL before issuing.
  Check the point in every covered leaf. Confirm a valid authorization path
  by revoking a test leaf. Record the issuer certificate digest, subject,
  CRL scope, CRL number, expiration, and a protected inventory of issued serials.
* Prefer a new issuer DN. For a repeated DN maintain serial uniqueness across
  all generations. The database prevents collisions in its own scope only.
  If the operator cannot ensure namespace separation and continued validation
  of every covered chain, do not proceed.

## Cutover

1. Stop all writers and issuance traffic. Resolve in-flight issuance incidents
   and verify consistency before switching the service role. Preserve the
   original store, identity, trusted roots and service TLS configuration.
2. Calculate the lowercase SHA-256 of the exact DER issuing certificate.
   For a PEM bundle use the first certificate, in issuer-first order.

   ```sh
   set -o pipefail
   openssl x509 -in issuer.pem -outform DER | sha256sum
   ```

3. In the outgoing configuration set `authority.revocationOnlyIssuerSHA256`
   to those 64 lowercase hexadecimal characters. Retain `authority.x509Profile`,
   the key reference and the original CRL configuration. Restart the old
   service normally, without any store initialization flag. This transition
   is irreversible on the original store. A failure after the retirement
   marker is recorded must be diagnosed with the pin still present.
4. Verify that the outgoing signer refuses certificate issuance, including
   direct signing, renewal, rekey and ACME finalization. An HTTP health
   response alone cannot establish this. Test the outgoing authorization
   path again and verify the CRL using its original issuer and scope. Then
   activate the new authority with its own full key pair. Exercise issuance
   and revocation on both distribution scopes using separate test leaves.
5. Check CRL signatures, issuer key identifiers, distribution points, update
   times, increasing numbers and target serials. Compare against the last
   trusted CRL number to detect stale caches. An absent serial cannot confirm
   that a revocation was never recorded.

## Revoke and inspect a specific certificate

The retired ACME listener accepts GET and HEAD for `directory` and
`new-nonce` under both `/acme/{provisioner}` and
`/2.0/acme/{provisioner}`. Both directories advertise the configured
canonical links. A POST to either `revoke-cert` must authenticate the exact
request URL and target. Preserve the original encrypted account and use the
directory URL recorded in that file. The revocation client does not create,
rotate or reopen the account on the retired authority. Issuance, account
changes and order recovery remain closed.

```sh
bigfoot ca revoke --cert leaf-and-issuers.pem --ca-root issuer-roots.pem \
  --acme https://old-acme.example/acme/enroll/directory \
  --acme-account-file account.jwe --acme-account-password-file account.pass \
  --check-crl --ca-url https://old-api.example --root service-roots.pem
```

The trust file for the HTTPS service is separate from X.509 issuance
anchors. For native revocation by serial, supply the target leaf-first chain
with `--target-chain` and use the appropriate provisioner credential.
For certificate-authorized native revocation, `--cert` supplies the target
unless a separate chain is given. The serial must match. Classical, ML-DSA,
SLH-DSA, composite signing and KEM targets use the same direct CRL check.
The issuer signs the configured distribution point into native leaves when
CRLs are enabled. A revoked certificate can still be absent from a cached
list. An unknown result after an interrupted mutation requires reconciliation
before any new request.

## Read the decision and the publication separately

Use `authority.authorityId` for the logical ID, or
`00000000-0000-0000-0000-000000000000` for an unassigned authority.
The issuer pin is always required. Use a positive serial in canonical
decimal notation. Only an authenticated super administrator can read
the HTTPS API route
`GET /admin/revocations/{base64url-authority-id}/{issuer-sha256}/{serial}`.
The first segment uses unpadded base64url. The SDK method
`AdminClient.RevocationStatus(ctx, authority.RevocationQuery)` binds all
three values into the signed path and checks the echoed scope.

```sh
bigfoot ca revocation status "$SERIAL" --authority-id "$AUTHORITY" \
  --issuer-sha256 "$ISSUER" --json --ca-url https://api.example \
  --root service-roots.pem --admin-cert admin.pem --admin-key admin.key \
  --admin-password-file admin.pass

bigfoot ca revocation status "$SERIAL" --authority-id "$AUTHORITY" \
  --issuer-sha256 "$ISSUER" --json --offline --ca-config ca.json
```

Use the offline command for a retired authority, or when the admin API
is disabled. Stop writers and control the full path to the existing store.
The reader checks the durable authority role and order schema without
loading signing keys or starting publication. It never bootstraps a store.
The JSON fields are `authorityId`, `issuerSHA256`, `serial`, `state`
and an optional `publication` with `number`, `distributionPoint` and
`present`. The states have the following meanings.

| State | Observation |
|---|---|
| `UNKNOWN` | The source or its records could not establish a consistent result. |
| `NOT_FOUND` | Neither issuance nor revocation was found in this scope. |
| `NOT_REVOKED_IN_STORE` | The issued leaf was verified and no decision was found in this store. |
| `REVOKED` | The decision is recorded. Current publication has yet to be confirmed. |
| `PUBLISHED` | The decision is recorded and the serial appears in a verified current issuer CRL in the distribution store. |

A successful status command exits zero even for an unknown observation.
An invalid query, unavailable endpoint, denied credential or unreadable
configuration exits nonzero. JSON goes to stdout and errors go to stderr.
External mirrors can lag behind the distribution store.

## Verify or refresh a distribution snapshot

```sh
bigfoot crl inspect --target-chain leaf-and-issuers.pem --ca issuer-roots.pem \
  --minimum-number "$LAST_TRUSTED_NUMBER" --format json snapshot.crl

bigfoot crl inspect --target-chain leaf-and-issuers.pem --ca issuer-roots.pem \
  --ca-url https://api.example --root service-roots.pem --format json

bigfoot crl regenerate --ca-config ca.json --issuer-sha256 "$ISSUER" \
  --password-file issuer.pass --json
```

Inspection accepts a bounded local DER or PEM list or an explicitly selected
HTTPS API. It never follows distribution links from the target. It verifies
the chain, issuing key, scope, signature, dates, number and serial. Pin the
last trusted number for rollback detection. The JSON `present` field reports
only this specific list. A failed verification exits nonzero.

Automatic publication remains enabled. Use regeneration only with all
writers stopped, the original signer, and an exclusively locked local store.
SQL regeneration is refused because the local command cannot ensure that
no SQL writer is active. Regeneration checks the signed predecessor,
pinned issuer, original scope and persisted revocations before signing
once. No network route can request regeneration. A successful `--json`
response identifies `state` (`PUBLISHED`), `issuerSHA256` and the decimal
string `number` in the distribution store. Errors exit nonzero. If the
receipt is missing or publication is uncertain, inspect the current list
and reconcile before repeating the command. During restoration suspension,
both offline status and regeneration are refused.

## Failure and recovery

An existing signed CRL from the pinned issuer and the configured distribution
point is required for retirement. A missing or mismatched record stops
activation. Every published serial, revocation time and reason must match the
durable store. Startup regenerates the CRL before serving requests and checks
the new list against all applicable records, including pending revocations.
The retired authority restricts signing to its startup proof and
CRLs. It checks the stored target against the original issuer. Reopening the
same database without the pin cannot restore issuance rights.

Ordinary startup refuses a missing or unmarked local store. A configured
retirement pin prevents [fresh initialization](local-authority-store.md).
Never remove the pin or initialize a new store with the outgoing key. A local
database cannot independently detect a complete rollback
of itself and its configuration. After a restore, isolate the service until
the operator reconciles issuer roles, order receipts, revocations, serials and
the last published CRL number with preserved evidence. An uncertain order
must never trigger a second signature.

For suspected compromise of either component, stop using the pair, including
for ordinary CRL signing. Follow the CA compromise procedure with the parent
issuer or trust administrators. Planned retirement cannot repair compromise.

## Check group dependencies before retirement

Review `bigfoot ca policy audit` and `bigfoot ca crypto summary`, then
inspect affected leaves with `bigfoot ca crypto impact`. Include scheduled
windows, prior issuers needed to verify a predecessor, outstanding CRLs,
temporary exemptions and each remediation return target. A successful
rekey leaves the previous certificate valid until its own expiry or
explicit revocation. Confirm both the recorded revocation and signed CRL
before dropping an old publication path. A group activation cannot retire
an issuer or override a compromise block.
