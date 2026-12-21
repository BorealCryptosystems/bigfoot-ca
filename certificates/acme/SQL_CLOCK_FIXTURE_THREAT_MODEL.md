# ACME SQL clock fixture, R1 — 21 December 2026

Candidate: `a015bbfceafd5f2de6d2b54f2cf2405f23a8365a`. Scope: replace the obsolete ACME unit fixture that assumes the removed classic finalization path. The expected result is a deterministic negative test proving that a SQL finalization store with no shared decision clock rejects a ready order before reservation or signing. No production behavior or public contract changes.

Method: OWASP trust-boundary analysis and STRIDE. The asset is the one-use ACME order and signer; the untrusted input is a finalization request and the store's asserted SQL capability. A local attacker may retry requests and influence order and CSR inputs but cannot alter the server's trusted clock or signing key. The SQL store clock is a trust boundary: local time is not a safe substitute when independent CA instances share the order.

| Threat | Likelihood / impact | Invariant and control | Negative evidence |
| --- | --- | --- | --- |
| Spoofed or unavailable SQL time permits inconsistent expiry decisions across instances | Medium / high | `acmeDecisionNow` fails closed when `SQLSharedFinalization` is true and `ACMEDecisionNow` is absent | New test invokes finalization twice, expects an error, unchanged ready status and no signer call |
| Replay signs a reserved order again after an uncertain outcome | Medium / high | V3 store records the one-use signing intent and rejects another reservation | Existing `db/nosql/TestClassicSigningErrorKeepsExclusiveIntent` and real process-kill integration test; neither is replaced |
| Test fixture conceals an application regression by implementing only removed SQL interfaces | High / medium | Test states the current SQL-clock boundary explicitly; real V3 tests retain signer/replay coverage | Targeted Go test, then full Windows/Linux campaign on the revised SHA |

The fixture uses no network, private key or persistent DB. This test alone does not prove SQL consensus-clock accuracy or the real signer path; those remain covered by the separately named store and integration tests. An independent review and final-candidate campaigns remain required before admission.
