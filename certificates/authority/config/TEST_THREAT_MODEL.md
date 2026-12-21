<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# Listener configuration test threat model

Revision 2. Scope: test fixtures in `authority/config`, `authority`, and the
HTTP/SCEP integration tests that construct a CA after API and ACME listeners
became separate required surfaces. Production listener validation and routing
are unchanged. This revision also covers the `TestAuthority_Revoke` mTLS
fixtures. Production revocation checks are unchanged. This model uses OWASP
trust-boundary analysis and STRIDE.

The assets are the API and ACME route separation, the public ACME origin,
certificate issuance behavior exercised by existing tests, and truthful test
results. An attacker can supply malformed or colliding configuration values;
the test runner can accidentally omit required fields, bind an unintended
socket, or treat an early configuration refusal as proof of a later invariant.
The boundary runs from fixture values through `Config.Validate` and
`ValidateListenerAddresses` to `authority.New` or `ca.Run`, then to the
separate API and ACME network listeners. A fixture using an in-memory
authority without `Run` does not prove a listener can bind or serve traffic.

| Threat | Invariant and control | Negative or positive evidence |
| --- | --- | --- |
| Missing ACME fields hidden by a test helper (S/T) | Keep explicit negative cases for an absent ACME address and public URL; provide both fields only in fixtures meant to reach another check. | `TestConfigValidate` must retain the expected missing-field refusals and its original root, key, DNS, TLS and address assertions. |
| API/ACME socket overlap (T/E) | Valid fixtures use distinct sockets; malformed and colliding listener tests remain unchanged. | `TestValidateListenerAddresses` still rejects overlap; authority and integration positives reach their intended assertions. |
| Invalid or misleading public origin (S/R) | Use a valid HTTPS origin; integration fixtures that start a listener derive its port from a reserved local socket. | SCEP/request-ID tests start the CA and reach their intended HTTP path; ACME interoperability is not inferred from these tests. |
| Early config failure masks certificate or SCEP behavior (D/R) | Update only the missing fixture fields and obsolete expected messages, not the product or the substantive test assertions. | Re-run affected named tests on Windows and Linux-native storage; inspect all remaining failures separately. |
| Secret or state leakage from tests (I) | Keep synthetic local credentials and temporary key material in test directories; do not add secrets to logs or fixed public network listeners. | Diff inspection and bounded test logs; no real production identity or external service. |
| Forged mTLS self-revocation (S/E) | A direct `Revoke` unit test must provide a matching `VerifiedChains` leaf, and a local durable `db.DB` must contain the exact issued certificate bytes before success. A `MockAuthDB` cannot prove issuance. | `TestAuthority_Revoke` retains refusal for absent verified chain and incompatible store, with a positive using an ephemeral local database and stored certificate. |
| Early mTLS refusal hides the intended assertion (R/T) | Assert the actual refusal and status before checking detail fields that are emitted only after the mTLS gate. Keep token, ACME and SSH assertions distinct. | Targeted `TestAuthority_Revoke` runs; inspect the error and database state after the negative and positive cases. |

The source fixture changes cannot establish ACME client interoperability,
published package behavior, or universal listener safety. The existing
reserve-and-close test-port helper has a race before bind; a port collision
must be reported as an environmental failure, not silently accepted. No
residual security risk is accepted by this model. Direct unit tests can supply
`VerifiedChains` values but do not prove a TLS handshake or peer validation;
the API boundary and real TLS tests retain that responsibility.
