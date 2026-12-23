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
