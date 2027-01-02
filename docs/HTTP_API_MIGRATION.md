# HTTP clients for Bigfoot CA 0.4.0

Update clients based on 0.3.1 to use the paths below. The classic API
accepts both the unprefixed paths and their `/1.0` forms. This guide
covers client changes only. The server requires a fresh
[storage baseline](local-authority-store.md).

## Removed paths

| Method | Removed path | Use instead |
| --- | --- | --- |
| POST | `/re-sign` | `/renew` |
| POST | `/sign-ssh` | `/ssh/sign` |
| GET | `/ssh/get-hosts` | `/ssh/hosts` |

Removed paths return 404 without redirection. Update routing rules and generate
credentials and proofs for the current operation and audience. Never repeat a
signing request merely because its response was lost. The MTC role continues
to exclude these classic operations.

## Native issuance references

For managed issuers, successful native signing, renewal and rekey return
`issuanceId` with the exact certificate chain in `api.SignResponse`. The SDK
retains that reference. The CLI commands `ca certificate`, `ca sign`,
`ca renew` and `ca rekey` display `Issuance <UUID>.` after successful local
processing, including scheduled renewals and classical, ML-DSA, composite
and SLH subject paths. The certificate files keep their existing PEM format.

This also applies to signing authenticated by a versioned X5C SLH proof,
whether its authentication chain is presented or referenced by fingerprint.
The provisioner's configured fixed issuer binding remains required; the proof
does not grant a new issuer-selection permission. If the managed operation
fails after reservation, HTTP 503 includes its `issuanceId`; the SDK exposes
an `IssuanceError` and the CLI retains the reference in its diagnostic. A
reservation alone does not prove issuance: consult the durable result without
resubmitting. Authentication failures before reservation have no issuance
reference. Embedders calling the authority directly can use
`SignWithSLHProofV1Result` to retain the same reference on success or error;
the original `SignWithSLHProofV1` signature remains available.

X5C also supports composite signing issuers. An ordinary X5C token on
`POST /sign` authenticates a classical or ML-DSA subject request; SLH subject
requests require the signed v1 application proof. The active X5C provisioner
must explicitly permit the subject profile. Both paths require a fixed issuer
binding in the managed registry and reject `issuerGeneration` selection.
The signing CA does not replace the provisioner's authentication trust roots.
Composite subject proofs remain outside the X5C adapter's capabilities.

A missing authorized issuer binding is a structured HTTP 403 refusal before
reservation, with no issuance reference. When an error response has an empty
message or a status inconsistent with HTTP, the SDK retains the actual HTTP
status and supplies a generic diagnostic without reflecting the invalid body.
Valid structured diagnostics and the stricter validation of reference-bearing
errors remain unchanged.

If verification, installation or a local lifecycle action fails after a
response has been received, the command still fails. The received reference
is preserved in its diagnostic or in the preceding result line. Inspect the
recorded result and the local files; do not submit another signing request.
On success, the certificate and any new private key owned by the command are
stored before reporting the reference. A failed output write retains its cause and reference
in the returned error, when the operating system lets the process return that
error. A closed output pipe may terminate the process without a diagnostic;
the already stored files remain available.
Invalid reference strings are refused without being echoed. A response that
does not supply a reference does not acquire a fabricated one.

An issuance reference is neither a read credential nor a replay token. Use the
existing authorized status interface for observation. Losing the entire
response does not provide a reference and never authorizes a second POST.

## Native scoped revocation

For a configured issuer registry, `POST /revoke` accepts a canonical nonzero
`issuanceId` UUID, a positive decimal `serial`, or both. When both are present,
they must identify the same issuance. A bare serial must resolve unambiguously.
Include `passive: true` and the applicable `reasonCode`. Omit an unavailable
serial rather than sending an empty string. With holder mTLS, omit `ott`;
an explicitly empty token is refused. The presented leaf must be the exact
target certificate. With a provisioner token, its subject identifies the
issuance UUID or an unambiguous serial within the authorized provisioner.

The scoped response contains `status: "ok"`, `issuanceId` and the boolean
`published`. Recording and publication are distinct: `published: false` means
recording succeeded but publication is not confirmed by that server response.
Even `true` is a server observation, not an independent check of the current
signed CRL. The legacy response contains only `status`; absence of publication
information is **unknown**, never a default `false` or `true` observation.

The Go client retains these fields in `api.RevokeResponse`. `Published` is a
pointer: nil means omitted. `RevokeWithContext` checks that a request with an
explicit issuance ID receives that same ID and an explicit publication
observation. It rejects ambiguous, incomplete or malformed results and does
not repeat the POST. A response decoding or transport failure does not prove
that recording failed. HTTP refusals with an empty body preserve their status
and request ID in `errs.Error`; they do not manufacture an issuance reference.

For native token or holder-mTLS authorization, the CLI accepts one reference:

```sh
bigfoot ca revoke SERIAL --issuance-id ISSUANCE_UUID \
  --provisioner PROVISIONER --provisioner-password-file /protected/password \
  --ca-url https://ca.example --root /etc/bigfoot-ca/service-root.pem
```

A generated token binds its subject to the selected UUID; a supplied token
must already name that UUID. The CLI displays the returned reference and
server publication observation separately from any independent CRL check.
Output failure after recording remains an error and must not trigger another
revocation POST. Offline and ACME revocation do not carry this selector and explicitly refuse it.
A scoped native SLH holder proof carries the same optional reference inside
its signed request. The proof must identify the exact recorded leaf and its
original provisioner; the historical Self permission still applies. It cannot
revoke a different certificate under a provisioner-wide right. Presented chains
must agree with the stored historical path; reference-only proofs resolve the
same leaf by its signed thumbprint. Proof consumption prevents replay.

`RevokeWithSLHProofV1` now returns `(*api.RevokeResponse, error)`, retaining
the issuance ID and publication observation. Callers must handle both return
values. The CLI reports the same fields for holder proofs as for mTLS. A
provisioner-authorized native request can still target an SLH subject by ID
and serial without presenting a holder proof.

The SLH proof SDK preserves response-read and close error causes. A truncated,
oversized or incompletely closed response is not confirmation of failure on
the server: the effect may already be durable. No automatic POST retry occurs;
callers must not resubmit the operation after such an error.

## Qualified CRL publication checks

`ca revoke --json` emits exactly one JSON object on stdout after confirmed
recording. It supports native token, holder mTLS, SLH proof and ACME account
revocation. Normal diagnostics remain on stderr. The fields are:

| Field | Meaning |
|---|---|
| `status` | `recorded`; this does not assert CRL publication. |
| `serial` | Decimal serial of the revocation target. |
| `issuanceId` | Validated scoped issuance UUID, omitted when unavailable. |
| `serverPublished` | Server announcement (`true` or `false`); `null` when unavailable, including the ACME response. |
| `crlCheck` | `not_requested`, `unconfirmed`, `absent` or `present`. |
| `crl` | Verified CRL number, distribution point and serial presence; omitted if no CRL was verified. |
| `issuerSHA256` | SHA-256 fingerprint of the verified target issuer certificate, in hexadecimal; present only with `crl`. |

With `--check-crl`, `absent` and `unconfirmed` produce a nonzero exit status
**after** the recording object has been written. Preserve that result; do not
repeat the revocation. Without `--check-crl`, `serverPublished: true` still
leaves `crlCheck: "not_requested"`. An absent serial describes only the verified
CRL snapshot, not an absence of durable revocation. A lost or invalid revocation
response emits no recording object; output failure also returns an error and
does not undo the operation. Neither condition authorizes a second POST.

The SDK CRL readers preserve HTTP status through `errs.Error`, and retain
underlying read and close errors for `errors.Is`/`errors.As`. They return no
bytes or publication result on failure and do not echo remote error bodies.

`ca revoke --check-crl --crl-url <complete-url>` checks the CRL at the exact
operator-selected publication URL after recording the revocation. Supply the
target chain with `--cert` or `--target-chain`, and its trust anchors with
`--ca-root`. The URL must match a signed distribution point of that verified
target. A mismatch is refused before revocation. Without `--crl-url`, the
existing `--ca-url` plus `/crl` behavior remains available for a legacy authority.

For independent observation, use `crl inspect --crl-url <complete-url>
--target-chain <leaf-first.pem> --ca <issuer-roots.pem> --format json`.
Add `--root <https-roots.pem>` for HTTPS; `--minimum-number <decimal>` refuses
a CRL older than an already trusted number. Select one of `--crl-url`, the
legacy `--ca-url`, or a local file. The JSON retains issuer fingerprint,
serial, CRL number, distribution point and presence in that verified snapshot.

HTTP and HTTPS publication URLs carry public signed CRLs. These requests do
not send service credentials, client certificates or cookies, and do not follow
redirects. HTTPS still verifies the server. No URL is fetched automatically
from certificate metadata. The read budget is 300 seconds; expiration leaves
publication unconfirmed and never triggers a second revocation POST. A missing
serial describes the current list only, not the absence of a durable decision.

SDK callers validate the explicit URL with `ValidateCRLPublicationURL` before
mutation, construct a `Client` for that complete URL, and call
`CheckCRLPublicationWithContext(ctx, target, minimum)`. The target comes from
`composite.VerifyRevocationTarget`. The method verifies signature, issuer,
scope, freshness and the optional minimum number before returning a publication.

## Certificate daemon failures

The CLI renewal daemons and the supported SLH rekey daemon stop with an error
after a failed request, response verification, file installation or service
reload. They retain the error cause and do not schedule another PKI operation.
Successful cycles continue on the configured schedule. A failed reload does
not undo a certificate already issued or installed. Check the durable result
and the local certificate/key files before restarting the command; configure
any external supervisor accordingly. A lost response is not proof that no
certificate was issued.

## SSH configuration

Send a single JSON object to `POST /ssh/config`, `POST /ssh/config/user` or
`POST /ssh/config/host`. The path selects the template family when the body
omits `type`. On the unsuffixed route, omitting `type` or sending an empty
string selects `user`. If supplied alongside a path selector, `type` must match
it exactly. Unknown, contradictory, repeated or null selectors return 400.
The body limit is 36 MiB. Supply all variables required by the configured
templates in the string map `data`. For example, a host template requiring
local certificate and key paths can use this body on `/ssh/config/host`.

```json
{"data":{"Certificate":"/etc/ssh/host-cert.pub","Key":"/etc/ssh/host"}}
```

Send paths only, never private key contents. Check the returned
`hostTemplates` or `userTemplates` before writing local files.

## Trust collections

Expect 200 instead of 201 on GET and HEAD for `/roots`, `/intermediates`
and `/federation` in both classic and MTC roles. JSON certificate collections
are unchanged. HEAD has no response body.

## SCEP

Use a single `operation` query parameter. GET supports `GetCACaps`,
`GetCACert` and `PKIOperation`. For `PKIOperation` send one percent-encoded
standard Base64 `message` on GET or a binary body on POST. Do not append
`message` to POST. The decoded limit is 2 MiB. HTTP servers and proxies can
enforce lower request-target limits, so prefer POST for large requests.

| HTTP status | Meaning |
| --- | --- |
| 400 | Invalid operation, ambiguous input, malformed or unreadable PKI message |
| 404 | Unknown provisioner or provisioner without SCEP |
| 413 | PKI payload exceeds the handler limit |
| 500 | Service failure, including a missing decryption identity |

A 400 on an unreadable envelope does not identify whether decryption or
inner decoding failed. Check the service and key provider if previously
valid requests start failing. For a signed SCEP reply, HTTP 200 also covers
a rejected challenge. Verify the responder signature, transaction ID,
recipient nonce and PKI status before accepting a certificate.

## Administrative credentials and mutations

Use a dedicated administrator certificate and key for the administrative API.
For example, read the issuance policy attached to an ACME account binding
by its reference or by its key ID. Provide exactly one selector.

```sh
bigfoot ca policy acme view --provisioner enrollment \
  --eab-key-reference gateway --ca-url https://ca.example.org \
  --root service-root.pem --admin-cert admin.crt --admin-key admin.key \
  --admin-password-file /private/admin.pass
```

For the same administrator flags, `ca policy authority view` selects the
whole CA and `ca policy provisioner view --provisioner enrollment` selects
one provisioner. With local administration, authority policy changes and
scoped policy access require a super administrator. Scoped policies require
exclusive administration storage. Binding key administration is restricted
to a super administrator or an administrator of that provisioner. Save the
one-time HMAC key from creation securely. Neither list nor reference reads
return it. Remove bindings before disabling the requirement on a provisioner.

For `PUT /admin/provisioners/{name}/webhooks/{webhookName}` the JSON name
must match the last path segment. A mismatch returns 400 without updating
any webhook. Keep the generated signing secret from creation in protected
storage and use a fixed HTTPS receiver without URL credentials. An update
preserves the secret and omits it from the update response.

The administrative SDK refuses redirects. A configured read retry signs a
fresh proof. POST, PUT, PATCH and DELETE are never retried by the SDK, even
with a retry callback. After interruption read the affected resource and
verify its state before deciding what to do. A lost creation response may
require replacing the credential if its secret cannot be recovered.

## Certificate groups on a prepared issuer service

The authenticated `POST /admin/issuer-populations` endpoint uses the same
authority and administrator checks as issuer administration, with separate
[population grants and JSON commands](population-administration.md).
The Go SDK uses `AdminClient.PopulationWithContext`. A proposed change
returns a plan fingerprint. Use that fingerprint for independent review,
approval and activation. After response loss, inspect `plan.show`. An accepted
activation can be observed again without applying the movements twice.

The handler rejects unknown or duplicate members, query parameters and
incompatible selectors. Expect HTTP 400 for malformed requests, 403 for
insufficient rights, 404 for a missing record, 409 for a stale or conflicting
decision and 413 for an oversized request. A 503 or interrupted response
can leave the outcome unknown. Successful simulations can describe
a denied operation. Read the decision reason before using the projection.
The response contains administrative data and must not be cached.

For native JWK issuance, bind the group to the token and exact CSR.
See [signature subjects](signature-subjects.md). Existing ACME wire fields
are unchanged. The server validates the order assignment and current rights
at finalization. Use compatible clients to consume new administrative fields
and any successor chain issued by a different generation.
