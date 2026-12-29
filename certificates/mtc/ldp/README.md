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

## Generation-bound compact continuity (experimental v2)

A new-format trust generation selects `Distribution: ldp-amendment-v2`.
This mode sends `GET /<log>/ldp?v=2&st=<start>&ed=<end>` and adds
`&hs=<size>` when the reader already retains a nonempty checkpoint. The
previous root stays local. The query uses unique, shortest decimal uint48
values and is bounded to 60 bytes. No implicit negotiation or v1 fallback
occurs. A GET reads a published checkpoint; it cannot cause signing.

The `LDPA0002` response contains the active list, a common authenticated
checkpoint with individually timestamped signatures, the certificate subtree
proof, an explicitly present or absent compact head consistency proof, and
an explicitly present or absent companion subtree proof. The head proof is
only a two-byte-length vector of SHA-256 hashes: its source size/root come
from the captured local head and its target comes from the checkpoint. A
present empty proof is distinct from an absent proof. The companion is
mandatory when the other canonical subtree is nonempty, and absent when it
is empty. At most three proof roles and 96 hashes per proof are accepted,
subject to smaller configured bounds.

If the published size is below `hs`, the server returns HTTP 503 with
`LDP_SERVER_BEHIND`. This is an unauthenticated availability statement, not
an observation of a signed older head. The client may try the next approved
endpoint under the same deadline and captured generation/head. An actually
authenticated older checkpoint produces `LDP_CHECKPOINT_OLDER`; equal size
with a different authenticated root produces `LDP_CHECKPOINT_DIVERGENCE`
and stops acquisition. Missing and invalid continuity proofs remain distinct
as `LDP_CONTINUITY_MISSING` and `LDP_CONTINUITY_INVALID`; invalid continuity
stops acquisition. An unauthenticated signature cannot produce an
authenticated-divergence verdict.

`transport.GenerationLDPClient.Retrieve` accepts a relative certificate and
an independently obtained current CRL when required. It returns the verified
certificate and an ephemeral `GenerationLiveSubtree` separately from
`LandmarkObservation`. Observed numbering and expiry are not independently
attested; the live handle's `Landmark` method refuses their use as a trusted
announcement. Neither the endpoint nor the list installs retained roots or
changes policy. The client owns no persistent per-subtree signer history.

The store conditionally compares all generation/security fields and the
applicable time window at durable head engagement. Configuration completion
reproduces the exact anchored record without an application-expiry veto.
The final decision checks current validity again and cannot return an expired
handle. Real I/O, cancellation and comparison failures still propagate; an
interrupted pair is never automatically repaired on restart. All physical
storage access uses nosql, including native-clock conditions.

These are separate extensions: local continuity is a Bigfoot guarantee beyond
MTC -09's explicit subtree-installation requirements; the companion proof
supports Bigfoot's complete-landmark acquisition; the marker and `hs` are an
experimental LDP extension. Local continuity proves consistency with this
reader's accepted history, not receipt of the globally newest checkpoint or
detection of every split view among independent readers. No interoperability
with an unmodified LDP -00 peer is claimed.
