# Persistent mTLS revocation qualification (version 2)

## Scope and method

This model covers the real CA integration test for a client certificate that
becomes revoked while its TLS 1.3 connection remains open. The test and its
evidence change; the CA, protocol, trust policy, and certificate lifecycle do
not. STRIDE is applied to the client, TLS connection, CA authorization, and
revocation store boundaries. OWASP guidance on broken access control,
cryptographic failures, and security logging informs the controls.

## Assets, actors, and trust boundaries

- Assets: the issued client certificate and private key, CA trust anchor,
  revocation state, protected renewal result, and test log.
- Actors: CA operator, legitimate certificate holder, and an adversary who
  retains a previously authorized TLS connection after revocation.
- Flow: a real CA and its durable database issue a certificate. A client with
  that certificate calls a protected endpoint, changes its revocation state,
  then calls the protected endpoint again through the same TLS connection.
  An HTTP connection trace records the actual connection identity and reuse.
- Assumptions: the local CA, CA/CLI binaries, database, and Go HTTP/TLS stacks
  are real. Loopback transport and a fresh test database bound the test. A
  mock authority or a reused `http.Client` alone cannot prove connection
  persistence. The test does not prove behavior for every endpoint or proxy.

## Threats, controls, and evidence

| STRIDE threat | Likelihood / impact | Invariant and control | Evidence |
| --- | --- | --- | --- |
| Spoofing: a certificate from another CA gains access | Medium / high | Verify TLS 1.3 peer chain and configured trust anchor in the existing real CA test. | Existing untrusted-root negative and real certificate issuance. |
| Tampering: revocation state is not applied to an established connection | High / high | Exercise the same protected renewal operation before and after a successful real revocation; require the specific `401 Unauthorized` from `authority.authorizeRenew` and no certificate result. A generic 4xx could hide an unrelated refusal. | New positive and negative statuses on the same traced connection. |
| Repudiation: a new handshake is mistaken for persistent authorization | High / high | Use `httptrace.GotConn`, require a non-nil connection, reuse flag, and identical connection object across the state transition. | Trace assertions for the real CA process. |
| Information disclosure: certificate, key, token, or response leaks to logs | Medium / high | Keep logs to statuses and boolean assertions; bound and discard response bodies; do not print key or token data. | Diff and targeted JSONL review. |
| Denial of service: unread response blocks reuse | Medium / medium | Bound response reads and close bodies before the next request; retain client timeout. | Existing request bounds and new trace path. |
| Elevation of privilege: revoked peer is authorized through stale TLS state | High / high | Recheck authorization at the protected application operation, with no fallback to bearer authorization. | Post-revocation renewal returns exactly 401 while connection reuse is proven. |

Residual limits: one loopback CA process and one connection do not establish
universal cache behavior, third-party TLS interop, or revocation latency under
load. A test failure is a defect or a qualification obstacle to investigate,
not a basis for accepting stale authorization. Any remaining risk requires a
release-authority decision.
