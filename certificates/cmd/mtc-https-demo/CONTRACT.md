# MTC HTTPS demonstration contract, revision 1

The server must run on Linux, serve one static HTML page on
`demo-mtc-9.borealcryptosystems.com`, and present Bigfoot-issued MTC-09
certificates over TLS 1.3 on TCP with HTTP/1.1. It preloads the standalone and
landmark-relative representations of one issuance. An exact
`trust_anchors` ID or the MTC-09 landmark group `caID.2.N.L` in the
ClientHello selects the representation; when both forms match, the landmark
form is preferred. Switching trust state must
not require a new issuance or a server restart. TLS session tickets are
disabled and the demonstration uses fresh TCP connections. HTTP/3 is absent.

The standalone certificate, relative certificate, private key, authenticated
landmark number, independent CA trust policy, hostname and page are operator
inputs. Startup refuses mismatched names, forms, keys, IDs, chains, usages and
expired certificates. The client independently verifies MTC proofs, CA
identity and authenticated landmark state. The server exposes no trust-state
download endpoint; landmark distribution is part of the client setup.

Success requires a real Bigfoot-issued certificate, a successful GET for each
form on distinct full TLS handshakes, including a group-only landmark request,
refusal of missing, wrong or out-of-range IDs and SNI,
and measured handshake time and socket bytes. The real Chromium MTC-09 build
must separately demonstrate initial standalone trust, landmark import and a
new relative handshake. Go tests alone do not establish Chromium
interoperability. A Linux cross-build alone does not establish Linux runtime
operation or public deployment readiness.

The applicable versioned threat model is [THREAT_MODEL.md](THREAT_MODEL.md),
revision 1. Applicable primary specifications, both dated 2 December 2026,
are [MTC-09 section 8](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09)
and [trust-anchor-ids-08 section 5](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08).
This contract authorizes local
development and testing only; publication and deployment require separate
authorization.
