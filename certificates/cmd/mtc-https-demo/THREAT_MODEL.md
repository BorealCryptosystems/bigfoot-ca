# MTC HTTPS demonstration threat model, revision 1

Method: trust boundaries, STRIDE and OWASP guidance for server configuration,
file input, authentication and resource limits. Primary sources, both dated
2 December 2026: [MTC-09 section 8](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09)
and [trust-anchor-ids-08 section 5](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08).
This model covers the local server, its Go test client and the shared
`mtctls` group matcher used by TLS server and client certificate selection.
It does not attest to a Chromium build or a public deployment.

Assets are the server private key, MTC certificate and proof, independent CA
policy, authenticated landmark number, hostname, static page and process
availability. The operator supplies local files. A network peer controls
ClientHello, SNI, HTTP requests and connection timing. A local untrusted file
source may supply malformed or mismatched inputs. CA key compromise, DNS
control and host compromise are outside this component and remain deployment
risks.

Flow and boundaries: Bigfoot ACME issues both PEM representations to the
operator; the operator places them with the private key and an independent CA
policy on the Linux host. The process parses these untrusted files before
opening TCP. The remote Chromium ClientHello crosses the network boundary
with an individual or group ID. The server selects a representation and sends
its certificate over TLS. Chromium imports signed landmark state through its
own authenticated distribution channel and verifies the proof independently
of the server. The Go client in local tests exercises the same protocol path
without claiming to be Chromium. Assumptions are correct operator custody of
the private key, accurate system time and independent trust distribution.

| Threat and boundary | Likelihood / impact | Required control | Evidence |
| --- | --- | --- | --- |
| Spoofing or tampering with identity | Medium / high | Check form, DNS name, validity, usage, matching key, configured ID and chain at startup; client verifies proof against its own policy | Real issuance integration, key and anchor refusals, client verification tests |
| Client without MTC support receives an MTC certificate | Medium / medium | Require TLS 1.3, exact SNI and advertised matching anchor ID or valid group; fail closed | Missing or wrong anchor and SNI handshake tests |
| Forged or overbroad landmark group selects an unsupported proof | Medium / high | Validate canonical bounded group patterns; only accept the MTC-09 CA/log/landmark ranges, bind the TLS marker to the matched path, and verify the proof with an authenticated subtree | Group-only and out-of-range handshake tests, altered proof tests |
| Group matcher changes mutual TLS client-certificate selection | Low / high | Require the same canonical pattern match for candidate choice and CertificateEntry marker; preserve independent certificate validation | `mtctls` client-auth group and out-of-range tests |
| Forged landmark state selects a relative proof | Medium / high | Landmark ID is derived from independently authenticated CA ID, log and landmark number; the relying party authenticates the subtree and verifies the proof | Landmark-relative verification and altered proof tests |
| Key or client information disclosed | Low / high | Owner-only private key file on Linux; no embedded key, remote address or secret in metrics | Permission check and source/log inspection |
| Malformed file, path or HTTP request | Medium / medium | Bounded regular files, descriptor-level permission check, strict PEM blocks, single startup page, host and route checks | Input and HTTP refusal tests |
| Connection exhaustion | High / medium | TLS/HTTP deadlines, header limit, connection cap and supervised shutdown | Configuration inspection and targeted integration |
| Session reuse masks trust transition | Medium / high | Disable server tickets; test separate TCP connections and `DidResume == false` | Per-connection metrics and Go TLS verification |
| Go result misrepresented as Chromium interoperability | Medium / medium | Keep results attributed to the exact client and build | Separate Go, Linux and Chromium qualification records |

The server does not cryptographically validate a presented MTC proof at
startup because it does not possess the client's independently authenticated
landmark subtree. A relying party must reject a bad proof. Network flooding,
runtime behavior on the intended Linux host, Chromium interoperability and
public trust-distribution operation remain to be qualified. No residual risk
is accepted by this document.
