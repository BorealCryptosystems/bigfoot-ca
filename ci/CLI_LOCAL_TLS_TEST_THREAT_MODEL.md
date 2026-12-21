# Local TLS peer test threat model

Version 2, 21 December 2026. Scope: the `certificate` CLI package test for
`getPeerCertificates`. The source candidate is
`a015bbfceafd5f2de6d2b54f2cf2405f23a8365a`. The intended result is to
exercise the existing client against a real TLS listener bound to loopback,
with an ephemeral certificate and explicit SNI, without public DNS or Internet
access. The test must observe both accepted and rejected connections; no
production API, security default or protocol is changed.

Method: STRIDE at the test process, loopback listener, TLS handshake and
temporary trust material boundaries, with OWASP review of untrusted addresses,
certificate verification, test isolation and resource cleanup. Sources are
`cli/command/certificate/remote.go`, `remote_test.go`, Go `crypto/tls` and
`net/http/httptest` behavior in the pinned Go 1.27.5 toolchain, and the
release qualification contract P0-07. The test is a unit-level regression
fixture, not a substitute for separate application and third-party
interoperability tests.

Assets are the client TLS verification result, peer certificate bytes, SNI
selection and availability of the test process. The actors are the test
runner and a local peer that may bind a loopback port. The attacker may
control public DNS/network responses in the old test, or cause a local port
collision; the test should never depend on a public server. Another local
process with the same user privileges can interfere with the test process or
temporary files and is outside this fixture's isolation claim.

| Threat | Likelihood / impact | Invariant and control | Negative or positive proof |
| --- | --- | --- | --- |
| Public DNS or peer changes cause false result (spoofing, availability) | High / medium | Bind an ephemeral loopback port and use only its address | Test passes with Docker network disabled; no public hostname lookup |
| Wrong SNI accepted (spoofing) | Medium / medium | With verification enabled the client rejects an absent server name on an IP address before handshake; the local server rejects a wrong SNI | Positive matching SNI and negative absent/wrong SNI |
| Untrusted or malformed certificate accepted (tampering) | Medium / high | Use a fresh local trust root for verification; keep the `insecure` option explicit in any separate case | Positive trusted certificate; negative untrusted certificate or name mismatch |
| Fixture leaks sockets, keys or files (information disclosure, denial of service) | Low / medium | Keep private key in memory, use a test-owned listener and `t.Cleanup`; use `t.TempDir` only if a root file is required | Cleanup and repeated targeted runs; no key in logs |

The local TLS fixture cannot certify public DNS behavior or an independent
server implementation. Those remain separate interoperability requirements.
An ephemeral key and certificate make bytes nondeterministic, while the
accept/refuse outcomes and SNI assertions are deterministic. No fixture key
is a release secret. The test must not weaken the client's default trust
verification or convert network unavailability into a silent skip.
