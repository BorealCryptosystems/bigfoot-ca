# MTC HTTPS demonstration server

This Go command serves one static HTML page over TLS 1.3 and HTTP/1.1. It
preloads the standalone and landmark-relative representations of one Bigfoot
MTC issuance, then selects one from the `trust_anchors` IDs in each new TLS
ClientHello. A synchronized client may send the single-log group
`caID.2.N.L` alone; the server selects the relative form when its landmark
number is at most `L`, otherwise standalone. The relative form is preferred
when both forms match.
Selection does not change the certificate body, reissue the certificate or
restart the server. The relying party must verify the MTC proof and its own
trust state; the TLS extension is only a selection signal.

Build from `certificates` with Go 1.27.5 or a newer qualified toolchain:

```sh
go build -o mtc-https-demo ./cmd/mtc-https-demo
```

Run on Linux with operator-provided files:

```sh
chmod 600 /secure/server-key.pem
./mtc-https-demo \
  --listen 0.0.0.0:443 \
  --domain demo-mtc-9.borealcryptosystems.com \
  --standalone-certificate /secure/standalone.pem \
  --landmark-certificate /secure/landmark-relative.pem \
  --landmark-number 1 \
  --private-key /secure/server-key.pem \
  --trust-policy /secure/trust-policy.json \
  --html ./cmd/mtc-https-demo/index.html
```

Use the actual authenticated landmark number, not the sample value above.
Both PEM files must represent the same issuance and match the private key.
Each file contains the MTC leaf and, for PKIX trust mode, the exact configured
CA chain. An optional first `CERTIFICATE PROPERTIES` PEM block must identify
the corresponding trust anchor. Its group pattern, when present, must match
the MTC-09 single-log pattern derived from the policy and landmark number.
The server derives that pattern if the block omits it. The policy is the
canonical JSON produced by
`transport.EncodeTrustPolicy` and must independently identify the CA, mirror,
log, hostname, server usage, limits and revocation policy. The private key
must be an unencrypted PEM file with owner-only permissions on Linux. Inputs
must be regular local files; the final file path cannot be a FIFO device or
symbolic link. They are read
once at startup, with size limits. Keep the policy and key files in
an access-controlled directory. Provide an OS-level service supervisor and
appropriate network access rules for a public deployment.

The process refuses an unknown anchor ID or a different SNI. TLS session
tickets are disabled. It allows at most 64 concurrent TCP connections, limits
HTTP header size and read/write time, and serves only `/` with GET or HEAD.
It does not start HTTP/3 or QUIC. Each handshake emits one `tlsmtc` line to
stderr with connection number, selected representation, success, elapsed
nanoseconds, socket bytes read/written during the handshake and DER leaf size.
These socket byte counts include TLS record framing and any handshake retries;
they are not an estimate of total page transfer. No client address is logged.

For the Chromium demonstration, use separate profile and trust-state
directories for the initial and landmark-enabled instances, disable QUIC in
the test browser, and close the first connection before the second attempt.
The second attempt must open a fresh TCP connection and complete a full TLS
handshake. Compare the two server connection numbers and representation
metrics, plus the client-side negotiated state. The exact Chromium flags and
trust-state import procedure require the modified MTC-09 Chromium build;
that build is not included here. Go integration tests exercise the two TLS
paths but do not establish Chromium interoperability.
