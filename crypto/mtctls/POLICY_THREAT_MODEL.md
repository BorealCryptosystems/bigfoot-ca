# TLS policy threat model, revision 3

Scope: the Go 1.27.5 `tlskex` and `tlsauth` policy backport in `mtctls`,
including ECH KEM selection, certificate-chain filtering, session resumption,
and MTC trust-anchor negotiation. Method: STRIDE and OWASP input-validation,
cryptographic-policy, and trust-boundary review. Sources: Go 1.27.5
`crypto/tls/policy.go` and related handshake code (BSD-3-Clause), RFC 8446
TLS 1.3, RFC 9849 ECH, and the `trust_anchors` draft implemented here.

The assets are peer identity, verified chains, negotiated key exchange,
session PSKs, ECH inner names, and MTC trust-anchor IDs. An active network
attacker can offer groups and ECH configurations, send malformed extensions,
and replay tickets. Configuration and cached session state may also cross a
trust boundary when supplied by callers. Tests use local ephemeral keys and
real client/server handshakes; no production trust anchor is involved.

| Threat | Required control | Negative and positive evidence |
| --- | --- | --- |
| ECH KEM bypasses a strict key-exchange policy | Client selection, server decryption, and retry advertisements apply `tlskex` to the KEM ID. | A supported classical ECH config is selectable with `all`, refused under `pq`, and absent from retry offers; a permitted PQ KEM remains selectable when available. |
| An unapproved CA key appears in a verified path | Every certificate in each accepted path satisfies `tlsauth`; the leaf check remains active with custom verification. | An allowed leaf with a disallowed intermediate is rejected; a fully allowed path survives. |
| A cached ticket bypasses a newly strict policy | TLS 1.2 resumes only when its original exchange and authenticated path remain permitted. TLS 1.3 follows the upstream fresh-exchange rule; authentication paths are filtered before trust recheck. | Real cached client and server certificate chains must refuse resumption after `tlsauth` excludes them, while an authorized full handshake and subsequent permitted resumption succeed. The existing direct filter check is insufficient evidence. |
| An MTC trust-anchor ID is replaced by PSK authentication | Trust-anchor handshakes neither accept nor issue resumable tickets, on both server and client. IDs select candidates but never substitute for chain and name validation. | Two real handshakes with a shared cache remain full, including a changed requested ID; server/client ticket gates refuse MTC resumption. |
| Malformed policy or ECH input causes fallback | Invalid policy values fail initialization; malformed ECH config is refused without a substitute configuration. | Subprocess startup and malformed-config tests fail closed. |

The bounded corpus covers each policy state relevant to these paths, one
classical and one permitted KEM, a malformed ECH config, allowed and forbidden
certificate paths, TLS 1.2 and 1.3 session decisions, and repeated MTC
handshakes. It is not exhaustive fuzzing or third-party interoperability.
The TLS 1.3 PSK tradeoff after a policy change applies when a generic caller
enables session tickets and retains a ticket key across that change. The
shipped MTC HTTPS service sets `SessionTicketsDisabled: true`, and the CA's
ordinary HTTPS listener uses Go's `crypto/tls` rather than this fork. No
resumption of an MTC trust-anchor handshake is claimed or accepted. A future
consumer that enables tickets must assess that separate deployment. The CPU
cost of additional default key shares still needs measurement on the shipped
paths before release admission; this model does not accept an unmeasured cost.

Revision 2 adds the active cached-authentication boundary: after a ticket is
issued, the policy may change while roots and server identity remain trusted.
The client must reject a cached server chain that is now forbidden, and an
mTLS server must reject a cached client chain that is now forbidden. Test both
with actual tickets, real certificates and `DidResume`, and use allowed-chain
controls to distinguish policy refusal from a broken cache or trust store.

Revision 3 narrows the product exposure of the generic TLS 1.3 PSK tradeoff
after checking the shipped MTC service configuration and the CA listener's TLS
implementation. It changes no handshake code or test verdict.
