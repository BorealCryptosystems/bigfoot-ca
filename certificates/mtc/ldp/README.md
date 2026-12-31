# MTC landmark distribution

This package implements the URI, request and proof structure from
`draft-ietf-plants-mtc-ldp-00` for Merkle Tree Certificates using the pinned
MTC -09 format. The LDP draft's extension OID remains unassigned. An issuer
enables LDP with `mtc.ldp.experimentalOid`, an explicitly chosen private
enterprise OID, and `mtc.ldp.maxExtensionBytes`. The public endpoint is the
configured `mtc.public.prefixUrl` followed by `/<logNumber>/ldp`. The issuer
places this noncritical extension in the certificate body before appending it
to the MTC log. No OID is assumed or substituted automatically.

The explicit legacy amendment response starts with `LDPA0001`. This marks a proposed amendment to
LDP -00: each CA or mirror cosignature carries its own nonzero production
timestamp. All signatures authenticate the same log size and root, and each
is checked separately against the configured freshness limits. An unmarked
LDP -00 response is not interchangeable with this format. The `landmarks`
vector uses the C2SP MTC-TLOG active-landmark text profile. LDP -00 refers to the text format in MTC -08 §6.4.3; MTC -09 instead
refers to external distribution formats, including C2SP. This reference
change alone does not imply a different list encoding.

The server returns a direct subtree consistency proof from the certificate's
`st`/`ed` interval to an already published, cosigned checkpoint. A request
does not trigger signing or mirror communication. The URI query must contain
one shortest-decimal `st` and one `ed`; malformed or unsupported intervals
are refused. Existing tile and checkpoint resources retain their paths.

### Refreshing an idle SQL log

For a PostgreSQL or MySQL authority the existing promotion loop can refresh
the checkpoint without issuing a certificate, advancing a landmark or
appending an entry. Once the older signature reaches half of
`mtc.public.maxCheckpointAge`, it reattests the exact confirmed origin, size
and root. The CA and mirror use independent production times. The original
issuance checkpoint and its publication receipts remain immutable.

The private mTLS mirror service must support the v2
`POST /internal/mtc/v2/mirror/public/refresh` operation and the refreshed
signature pair in the v2 restore request. Upgrade the mirror before the CA.
Both services must have compatible clocks and freshness limits. Set
`promotionInterval` comfortably below half the checkpoint age to leave
time for SQL, Guard, and mirror calls. A delayed promotion or an unavailable
signer can leave a gap in distribution. A GET cannot renew the snapshot.

The refresh uses one durable claim per signer and scheduling window under
the active SQL owner. The window is half the configured maximum age rounded
down to whole seconds, with a minimum of one second. These receipts consume
storage even on an idle log. An unresolved claim blocks new effects and
requires reconciliation. A new time window cannot release the claim.
The serving snapshot is derived in memory from both confirmed results.
Restarting a service revalidates the original publication and may require
a new pair of signatures. Restoring a receipt never resets freshness.

For a client, `RetrievalPolicy` is authenticated separately for each CA and
contains the exact allowed base URIs, the allowed destination CIDRs, the
experimental OID, optional DER TLS roots and explicit limits for the URI,
response, proofs, signatures, landmarks, time and freshness. Empty CIDR or
URI lists are invalid. Empty TLS roots select the host's system trust pool.
The timeout bounds the complete retrieval across all allowed endpoints.
The certificate may advertise more URIs than the policy allows. The client
parses the complete extension within `MaxURIBytes` (at most 4096 bytes), skips
every URI absent from `AllowedBaseURIs`, and fails retrieval if none of the
advertised URIs is approved. The policy list controls network access, not the
number of URIs an issuer may advertise.
Only HTTPS is accepted; credentials, query and fragment in a base URI are
rejected. DNS is resolved before dialing, every attempted address is checked
against the configured CIDRs, environment proxies are ignored, and redirects
are refused. A percent-encoded path remains part of the exact pinned URI;
decoded traversal, repeated separators and backslashes are refused. The URI
may end in one literal `/`; a percent-encoded trailing slash is refused. The
URI and LDP server never provide MTC trust keys.

The verifier checks the certificate path, name, usage, current CRL, MTC proof
structure and locally reconstructed source root before retrieval. It then
checks the active-landmark list, the configured cosigner quorum, each
signature's timestamp, each consistency link and the final signed root. It
rechecks certificate and policy validity at acceptance, including CRL freshness.
The C2SP list supplies landmark numbering and expiry; the signed checkpoint and
proofs establish the certificate subtree's cryptographic authority. A failed
fetch or verification refuses that relative representation. A separately
verified standalone representation can still be used.

LDP retrieval reveals the requested `st`/`ed` interval to the configured
endpoint. The limits in `RetrievalPolicy` are mandatory and have no implicit
fallback. This implementation does not claim wire interoperability with
unmodified LDP -00 implementations until its OID and timestamp format are
resolved in the draft.

## Generation-bound checkpoint continuity (experimental v3)

Select `ldp-amendment-v3` in the approved generation's `Continuity.Sources`
and configure the corresponding LDP policy. The first source equals
`Distribution`. Every certificate and every approved endpoint uses the same
protected head for a pinned instance and log. Requests expose only the
certificate interval, plus the archive block and selected representation
if historical material is needed. The [wire specification](../../../docs/mtc-continuity/wire-v3.md)
defines the requests, limits, verification rules and remaining disclosure.

The active list supplies observations about landmark numbering and expiry.
It never installs retained roots or authorizes a Trust Anchor ID. Only
individually timed, authenticated votes count toward the checkpoint quorum.
The reader checks both the certificate subtree and its companion when
nonempty. It independently validates the extension from the local head.
An older response can validate one certificate only with explicit local
authorization and a proof to the current head. It yields no reusable handle.

A transport failure permits another approved endpoint under the original
deadline. Conflicting authenticated roots at equal size suspend the journal.
Inspect both roots locally, resolve the incident independently, and approve
a new local policy identifying the exact preserved head and the conflict.
Restarting, switching sources or disabling the profile cannot clear an alarm.
Publication uses two independently protected NoSQL domains. Completion of a
partially published pair requires explicit application of the approved policy.
Restoring both domains to matching stale copies defeats local rollback detection.
No compatibility with an unmodified LDP-00 peer is claimed for this extension.
