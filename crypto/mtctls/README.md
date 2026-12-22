# mtctls

`mtctls` is a local fork of Go 1.27.4 `crypto/tls`, with selected Go 1.27.5
key exchange and authentication policy changes, for TLS 1.3 trust anchor
identifier negotiation. It lives in the Bigfoot CA `crypto` module and uses
the draft `trust_anchors` wire format. It adds no uTLS fingerprinting API.

The CA also uses this package for its managed, non-MTC HTTPS listeners.
See [listener configuration](../../certificates/HTTPS_CLIENT_AUTH.md#independent-tls-13-settings)
for the fifteen default TLS 1.3 PQ schemes, exact names and peer limits.
`Config.CipherSuitesTLS13`, `ServerSignatureAlgorithms`,
`ClientSignatureAlgorithms` and `ClientCertificateSignatureAlgorithms`
restrict independent choices on a server. A nil list keeps the implementation
defaults. An empty non-nil signature list has no usable scheme. Call
`ValidateServerPolicy` with the service identity before accepting traffic.
For a TLS 1.3 CertificateRequest the verified path policy determines
extension 50 independently of extension 13. Equal lists need only extension 13.

Use immutable `ClientPathAnchors` (server) or `ServerPathAnchors` (client)
along with the corresponding conventional pools to verify SLH-DSA paths.
Supply the complete ordered intermediate chain. The verifier checks the
path and usage with bounded work. Revocation remains a separate application
check. Never carry session keys across trust or authorization changes.
Explicit signature restrictions are bound into TLS 1.3 server tickets.
A custom ticket wrapper must authenticate and preserve `SessionState.Extra`.
The CA's HTTP adapter exposes the public TLS state to handlers. The private
Go keying-material exporter is unavailable on that projected state.

The default TLS 1.3 ClientHello offers `X25519MLKEM768` and a P-384 key
share. `GODEBUG=tlsdemote256ecc=0` restores the earlier X25519 fallback and
classical curve order. The inherited `tlsmlkem=0` and `tlssecpmlkem=0` settings
disable the corresponding default hybrid groups. `GODEBUG=tlskex=no256ecc`
disallows standalone X25519 and P-256 exchanges; `tlskex=pq` requires a
post-quantum exchange and TLS 1.3. `GODEBUG=tlsauth=no256ecc` rejects P-256 and
Ed25519 certificate keys and also excludes SLH-DSA. `tlsauth=pq` requires
ML-DSA authentication and TLS 1.3. Neither setting enables SLH-DSA.
The authentication policy applies to the verified chain and session
resumption. Invalid `tlskex` or `tlsauth` values stop initialization. These
settings are read at process startup. Test compatibility with clients and
measure the handshake cost in the intended deployment before enabling a
stricter policy.

For generic TLS 1.3 resumption, the fresh key exchange follows `tlskex`, but
the resumption PSK still depends on the original exchange. Trust anchor
negotiation suppresses session tickets, so those handshakes cannot resume by
ticket. `mtctls` follows the upstream policy here; it does not
claim that changing `tlskex` retroactively strengthens existing tickets.

`Config.RequestedTrustAnchorIDs` advertises anchor identifiers in
ClientHello. `Config.RequestedClientTrustAnchorIDs` advertises them in
CertificateRequest when client authentication is enabled. A non-nil empty
slice advertises an empty list. Each `Certificate.TrustAnchorID` identifies
the anchor of that configured certification path. A path may also list
`Certificate.TrustAnchorGroupPatterns` as canonical binary min/max component
pairs from `draft-ietf-tls-trust-anchor-ids-08` section 5.3.1. A matching
individual ID or group pattern selects the path and sets the CertificateEntry
match marker. Invalid patterns do not match. The caller must configure
TLS 1.3 as the minimum version for client negotiation.

The extension selects a candidate path; it does not authenticate the path.
For an MTC certificate, the application must configure `VerifyConnection`
to validate the proof, CA identity, name, validity and revocation under its
independently configured MTC trust policy. When PKIX verification is disabled,
the client refuses trust anchor negotiation without that callback. The server
must similarly validate MTC client certificates in its authorization path;
it refuses `RequestedClientTrustAnchorIDs` without a certificate request and
a `VerifyConnection` callback. That callback can inspect
`ConnectionState.RequestedTrustAnchorIDs` to bind the validated issuer to the
ID sent in the handshake.

MTC standalone paths use the CA ID; landmark-relative paths use the exact
landmark ID `caID.1.logNumber.landmarkNumber`. Their single-log landmark
groups are `caID.2.logNumber.latestLandmarkNumber`. The available anchor
list used for recovery still contains individual IDs. `Dialer` can
retry once when the first handshake fails after the server has advertised
available IDs. It selects only an ID present in `RecoveryTrustAnchorIDs` and
not already requested. The application must still validate the certificate
under its own trust policy on the retry. Generic trust anchor group
interoperability and FIPS/BoringCrypto operation are not qualified. Trust
anchor negotiation with QUIC or configured ECH is refused. A server without
ECH keys or a key callback can process a parsed outer offer such as ECH
GREASE (RFC 9849, Section 6.2.1). It uses only the outer ClientHello and
does not accept an inner identity. Session tickets are suppressed
when either side negotiates trust anchor IDs, so resumption cannot bypass full
certificate validation. Trust anchor negotiation is experimental.
MTC authorities retain their own transport and service identity. Their API
and ACME HTTPS listeners do not present an MTC TLS identity.

For a completed TLS 1.3 handshake, `ConnectionState.LocalCertificateMessageBytes`
reports the exact serialized length of the `Certificate` Handshake message
sent by this endpoint, including the four-byte Handshake header and any
certificate entry extensions. It is zero if this endpoint did not send such
a message, including a resumed handshake. The value excludes TLS record
framing, encryption overhead and other handshake messages; it is distinct
from the DER certificate sizes and from socket byte counts. The message
format is defined by [RFC 9846 §4.4.2](https://www.rfc-editor.org/rfc/rfc9846#section-4.4.2).
An empty client `Certificate` message still has a nonzero serialized size;
the counter does not establish that a certificate was presented or accepted.

`PROVENANCE.tsv` records each copied or adapted source file. `LICENSE`
covers copied Go code; `LICENSE-UTLS` covers the portability adaptations
copied from uTLS. Both are BSD-style licenses.
