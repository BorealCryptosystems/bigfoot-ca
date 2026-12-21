# ML-DSA revocation recovery fixture threat model

Version: 2026-12-21, candidate `e1c1c4ec6d7f3a684bc8053dbb6b4c59d30fc6b6`.
Scope: `TestMLDSARevocationPersistsAfterCRLStoreFailure` only; no product change.

## Method and boundaries

OWASP testing guidance and STRIDE are applied to the mTLS revocation request,
authority, durable issuance/revocation database, and published CRL. The test
creates local ML-DSA certificates and uses a real bbolt-backed `db.DB`. The
attacker controls request certificate, serial, and supplied verified-chain
metadata, but cannot write the authority database. The test closes the real
bbolt handle after a durable revocation write, then attempts `StoreCRL` on that
closed handle through the authority's CRL callback. It reopens the same file
to verify persistence and recovery. This is a unit-level storage outage
injection, not proof of physical disk failure.

## Threats, controls, and evidence

| STRIDE threat | Likelihood / impact | Required control | Negative or recovery evidence |
| --- | --- | --- | --- |
| Spoofed issued client certificate | Medium / high | Exact DER must already be stored by the same CA in concrete `db.DB` | Unregistered certificate denied; no revoked row |
| Tampered TLS chain or serial | Medium / high | First verified leaf and request serial bind to the certificate | Missing chain, wrong chain, wrong serial denied |
| Denial of service during CRL publication | Medium / high | Revocation remains recorded after CRL storage failure and can be included by later generation | Closed bbolt handle refuses `StoreCRL`; same file retains one revocation; subsequent real CRL signed by issuer |
| Stale issuer after key rotation | Low / high | Previously verified certificate remains eligible for self-revocation | Old-issuer path remains tested after rotation |
| Repudiation through mock storage | Medium / medium | Assertions read durable bbolt rows and parsed CRL | Real store queried after each boundary |

The fixture excludes full TLS handshake verification and physical I/O faults;
those require separate integration evidence. It must not claim to qualify SQL
or independent CRL consumers. Residual risks are not accepted by this test.
