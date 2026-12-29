# MTC issuance, validation, and continuity

The `mtc` packages provide an append-only log, checkpoint services,
standalone certificate assembly, and independent validation. They do not
start a public CA listener or configure a CA. The authority must authenticate
and authorize a request before the issuer appends its entry.
Bigfoot CA requires Go 1.27.5 or a newer qualified toolchain for standalone
certificate issuance and validation.

See the [Bigfoot OID registry](../../docs/oid-registry.md) for the demo CA, mirror,
TLS Trust Anchor IDs and experimental LDP extension.

## Components and data ownership

| Package | Persistent state | Responsibility |
| --- | --- | --- |
| `ledger` | CA log | Exact entries, incremental Merkle nodes, prepared and published checkpoints |
| `cosign` | CA view | Durable signing intent and CA checkpoint signature |
| `guard` | Independent database | Atomic pre-signature reservation and confirmation |
| `mirror` | Mirror log and state | Independent entry verification, checkpoint and subtree cosignatures |
| `worker` | Uses the stores above | Reconciles and completes one checkpoint cycle at a time |
| `runtime` | Opens the CA log and view | Checks the configured signer and store boundaries, then reconciles with the independently supplied guard and mirror before activation |
| `transport` | None | Bounded HTTPS/mTLS RPC and C2SP mirror submission and monitoring handlers |
| `issuer` | Uses the CA log | Adds an authorized entry and completes a certificate after publication and subtree cosignatures |
| `certificate` | None | Encodes standalone certificates and verifies proofs, CA policy, and supplied revocation information |
| `landmark` | Uses the CA log | Supervises landmark allocation after publication |
| `truststate` | Trust configuration and independent high-water files | Rejects simple rollback of authenticated trust updates |

All stores are scoped to one configured log origin. The CA's authority store
holds ACME state and the MTC journal. The CA signing view uses a separate
restoration target with the same configured `nosql` driver. When lifecycle
validation is enabled, its state and anchor use two further targets of that
driver. The guard and mirror choose their own backends independently. Do not
restore the CA's separate targets as a single backup. The authority role pins
the local view and lifecycle targets. Local bbolt authority stores wait at
most five seconds for a file lock; the direct library `runtime.Open` path
waits at most one second. These are startup supervision limits, not expected
opening times. The caller must supervise `worker.Run` with the CA lifecycle, cancel its
context on shutdown, and wait for it to return before closing stores.
`runtime.OpenLocalStores` and `runtime.OpenFencedStores` receive already
configured stores, service clients and a signer; they do not start a guard or
mirror process, load a private key or expose an HTTP route. They run a
reconciliation step before returning.
The caller must stop the checkpoint and landmark loops before `Runtime.Close`.

An MTC authority requires `authority.authorityId` as a canonical, nonzero
UUID, assigned once before initialization and retained in its configuration.
It identifies the logical authority independently of the protocol's binary
`mtc.caId`, mirror ID, log origin and the journal's generated storage-domain
UUID. The durable authority role records it; changing it at restart is
rejected. Choosing another UUID does not migrate or repair an existing store.
The configuration check performs this validation without opening a store.

For an existing version-3 MTC store that predates these UUID fields, stop all
writers and use the local identity-binding command once. Keep the original
CA ID, mirror, keys, log number, provisioner and store paths in the configuration.
Set `authority.authorityId` to the operator-selected canonical UUID, then run:

```sh
bigfoot-ca mtc bind-identity /absolute/path/ca.json <authority-uuid>
```

The configuration must be an owner-only regular file without symbolic links;
the operator must control the store tree. The command compares the complete
legacy role and validates the existing journal before atomically recording the
authority UUID and a fresh journal-domain UUID through nosql. Its JSON result
contains only these public identities and the log origin. It does not change
certificates, entries, proofs, counters, keys or auxiliary stores. It starts no
service and makes no signer, guard or mirror request. The SDK equivalent is
`ca.BindLegacyMTCIdentity`, under the same offline ownership conditions.

An already bound store, a partial binding or a mismatched role is refused.
This command is not a missing-marker repair procedure. If an update reports an
unconfirmed outcome, inspect the existing identities before further action;
never remove a marker to retry. Normal startup still rejects a missing identity.

For an embedded application sharing a local guard with X.509 registries,
call `CA.MTCParticipant()` after `ca.New` and before `CA.Run`, then include
the returned participant in `registry.NewGuardWithMTC`. The observer borrows
the authority's existing nosql owner and rechecks the journal identity and
the role captured during startup. It cannot be reconstructed from a remote
request or a public identifier alone. No additional store is opened.

The guard pins the complete domain set. Its public key reservations prevent
MTC signing material, including a component of a composite key, from being
registered as an X.509 CA, subject, listener or enrollment key. Reservations
remain after restart; a failed installation can retain conservative public
reservations and grants no permission. Each observed cosigner ID remains
bound to its role, public key and signature parameters; reopening the guard
cannot assign that ID to another key or role. These public bindings do not
authorize changing the configured mirror. Omitting a previously registered
participant is refused. This SDK registration does not attach an append
adapter or start services, and must not be treated as authorization to append.
The caller must stop services before closing their owned stores.

For an embedded MTC CA, use [explicit local initialization](../../docs/local-authority-store.md)
with `--initialize-local-store` once on new, reserved stores. Remove the flag
for all subsequent starts. Configure `db` and `mtc.viewStore` with the same
driver (`bbolt`, `badger`/`badgerv1`, or `badgerv2`) and distinct local
targets. Leave `mtc.journalPath` and `mtc.viewPath` empty: the journal lives
in the authority database. If `mtc.lifecycle` is enabled, configure its
`stateStore` and `anchorStore` with that driver and separate targets; leave
`statePath` and `anchorPath` empty. A new authority publishes its role, ACME
schema and journal genesis together only after confirming that its authority
store is empty. An independent empty view is initialized and verified first.
If view initialization succeeds but authority publication does not, startup
refuses the incomplete pair until an operator inspects and repairs it offline;
it never reuses that view to create a second authority history. An occupied
or inconsistent store is refused. A local checkpoint signing
intent with no durable exact signature is left for reconciliation; it does
not authorize another call to the signer.

The CA and mirror use distinct ML-DSA-44 signers. This code receives signers
through `crypto.Signer`; it does not store private keys. The guard must be
reachable before the CA signs. A mirror signature is returned only after the
entries and checkpoint have been verified and committed. No CA-only fallback
is provided. Mirror checkpoint cosignatures carry a positive POSIX timestamp
from the mirror host clock; subtree cosignatures with a nonzero start use
timestamp zero as required by C2SP. A misconfigured clock can make a
checkpoint unacceptable to verifiers and must be monitored by the operator.

## Network configuration

`transport.NewGuardHandler` and `transport.NewMirrorHandler` expose private
versioned RPC. `transport.NewC2SPMirrorHandler` exposes C2SP submission and
tiled monitoring paths. Constructing a handler does not start a listener.
The server must require and verify TLS client certificates for write paths,
use TLS 1.3 or later, configure read, write, and idle deadlines, and bind only
to the intended interface. The handlers also pin the permitted client
certificate fingerprint. `RoleFingerprints` rejects identical guard and
mirror client identities. Configure explicit HTTPS destinations and explicit
trust roots in the client; it refuses an implicit system trust store. Use a
private, controlled root for the guard and mirror services. Redirects and
proxies are disabled.

`transport.Limits` sets the maximum request body bytes and concurrent write
handler calls. `MaxMonitorConcurrent` bounds monitoring reads separately;
zero uses `MaxConcurrent` as the monitoring limit, still with a separate
semaphore. `transport.ClientOptions` sets request and response byte limits and a
timeout. The bounds are effective during body reads, including chunked
requests. Select values that cover the configured maximum log entry and
checkpoint batch. Monitoring endpoints can reveal certificate contents;
protect their exposure according to the issuance policy.

## Trust generations for new CA instances

The read-only `GenerationVerifier` SDK validates against the caller's trusted
`now` instant, held constant for that operation. Its final check confirms the
current policy and revocation bindings; it does not advance that logical clock.
Live acquisition and `GenerationLiveSubtree` additionally require current host
and native transaction time at acceptance. Supplying a historical `now` cannot
bypass this live check. Clock sampling follows the transaction comparisons and
precedes commit/fsync; neither API guarantees continued validity on receipt.

A change after the acceptance snapshot is a conservative refusal, including
an independent log advance or an optimistic conflict on identical values.
`HEAD_CONFLICT`, `GENERATION_CHANGED` and `REVOCATION_CHANGED` distinguish these
cases. The failed call is not retried automatically and does not block unrelated
operations. An earlier monotonic advance already present in the snapshot remains
usable. An incomplete pair is a separate state requiring explicit administration.
`GENERATION_OBSERVATION_FAILED` preserves a final read error after both writes
returned success. Inspect current state; this marker alone neither requests
completion nor permits replay. Definitive native transaction refusals preserve
their cause without claiming an incomplete installation.

For lifecycle validation under a replaceable cosigner policy, set
`mtc.lifecycle.trustMode` to `generation`, `instancePinFile` to a public
`TrustInstancePin` file, and `instancePinDigest` to its independently approved
SHA-256 (JSON base64). Omit the historical `policyFile` and `policyDigest`
fields in this mode. Retain the existing explicit client identity, resource
limits, and independent `stateStore`/`anchorStore` settings. The pin binds the
CA instance and public key; it does not attest any subtree or policy.

`crlSource` is mandatory in this mode: `published` reads the authority's current
published CRL; `file` requires `crlFile`, a local DER path read afresh within the
active generation's size limit on every validation. File mode never falls back
to the published CRL. A missing, oversized, malformed, expired or improperly
bound CRL refuses the affected validation. Modification times do not establish
freshness. The generation's revocation policy controls whether a CRL is
required; selecting a source does not disable signature, issuer, scope, date
or rollback checks.

Install the approved generation explicitly before starting the CA. The CA
opens existing domains only: it never bootstraps, migrates, or silently
completes an interrupted generation. The lifecycle consumer requires
`c2sp-private`; the independent SDK and client retrieval command support the
other documented generation distribution modes. Administrative preparation of
PostgreSQL/MySQL lifecycle stores through `bigfoot-sql-init` selects the
new generation table from `trustMode`; preparing the schema does not install
a policy. Runtime accounts only require data access to that prepared schema.
See the [client generation commands](../../cli/docs/mtc.md) for file-based
bootstrap and retrieval, and `truststate.OpenGenerationForUpdate` for an
application that already owns admitted nosql handles.

An expired or incompatible reader policy disables the affected lifecycle
validation, while historical certificate and proof services remain available.
Foreign stores, keys, or instance pins are startup errors. An interrupted
pair is not accepted for validation and is not repaired on restart. Close or
cancellation failures are not downgraded to a policy-unavailable diagnostic.

For an explicit operational mirror change, stop the relevant writers as
required by the mirror-change command. Prepare the new mirror and checkpoint,
install the generation authorizing that mirror, then change the operational
mirror and restart. The mirror preflight reads the active generation without
writing it. An old standalone certificate whose signatures no longer satisfy
the policy is not promised continued acceptance.

Live retrieval first authenticates the checkpoint and complete subtree proof,
then conditionally commits the head under the captured security state. If an
application validity bound expires after the anchor commit, configuration
completion still writes the exact anchored state; final acceptance refuses the
expired result. Policy, CRL, leaf and selected PKIX-path validity bounds are
checked at final acceptance. I/O errors, cancellation, and concurrent changes
remain distinct failures; they do not trigger automatic policy repair.

## Standalone issuance and validation

`authority.SubmitMTCWithContext` checks the CSR signature, OTT, provisioner,
template, constraints, and applicable hooks before calling `issuer.Submit`.
The caller supplies a 32-byte idempotency key. A retry uses the same key and
request content with a fresh authorized OTT; the journal reuses the original
entry only if the current authorized certificate body matches it. Absolute
validity times may advance, but a changed lifetime, SAN, usage, extension or
other signed field causes a conflict. A distinct issuance uses a new
idempotency key. Authorization webhooks run on each retry and may repeat
external side effects; they are not part of the journal's atomic transaction.
The legacy webhook request has no operation idempotency field. The MTC request
ID is calculated only after authorization and template processing, so it is
not sent to the webhooks. Webhook operators who need exactly-once external
effects must use their own idempotency policy; MTC guarantees one log entry
for a matching authorized retry. Authorization webhooks are never skipped
because an earlier entry exists.
The latter is a library boundary for already authorized requests and must not
be exposed directly to clients. An append returns a request ID and log index,
not a certificate. `issuer.Complete` returns `ErrPending` until the covering
checkpoint is published; it then requires CA and mirror subtree signatures
and checks the assembled certificate with `certificate.VerifyStandalone`.
The unsigned certificate body and its log entry are persisted atomically, so
completion can resume after process restart. The first completed DER is also
stored with its log index and serial; concurrent completions return that same
DER. `authority.CompleteMTCWithContext` registers it in the ordinary AuthDB
before returning it to a caller. The request ID is not a credential; a public
retrieval protocol must authenticate its caller.

The validator takes the certificate DER and all trust inputs explicitly. Its
reference profile requires distinct ML-DSA-44 CA and mirror keys. The caller
must select `TrustPKIX` or `TrustDirectKey`. `TrustPKIX` requires the MTC CA
certificate and configured roots, and checks its critical MTC capability,
serial range, chain, name constraints, and certificate policy. `TrustDirectKey`
pins the CA public key and CA ID directly and rejects supplied chain material.
In that mode no CA certificate key usage or path constraint can be checked;
the operator's direct-key policy supplies those restrictions. A failed PKIX
check never falls back to direct-key trust.
It never fetches chain or revocation information over a
network. `RevocationCRLRequired` needs a current, complete, direct CRL signed
by the configured CA key; `RevocationByPolicyNotRequired` is an explicit
policy choice. The generic out-of-band `GenericTrustPolicyV1` encodes that
choice as `"crl"` or
`"not-required"`. The latter requires empty CRL material and zero CRL bounds;
it does not establish non-revocation and must be independently approved by
the policy authority. An unavailable CRL cannot change a `"crl"` policy.
Half-open serial ranges are checked independently. The
authority's `GenerateMTCCRL` method selects only completed MTC serials from
AuthDB, signs a complete direct CRL with the CA cosigner key through the
narrow `SignDirectCRL` interface, and stores it in the existing CRL slot. An
authority using this method must configure positive CRL byte and entry bounds.
The AuthDB CRL slot stores a durable writer identity with its DER. A classic
CRL, including an older record without a writer mark, cannot be replaced by
MTC; an MTC CRL cannot be replaced by the classic writer or a different MTC
origin. On bbolt, Badger v1/v2 and the supported SQL backends, both writers
use a conditional atomic write and a conflict fails closed. On other AuthDB
backends, MTC CRL writing is unavailable and the classic writer keeps its
direct-write behavior. Do not move an MTC CRL
slot to such a backend or run a binary predating the owner mark against it;
older binaries do not enforce this exclusivity. With `GenerateOnRevoke`, a
classic revocation is recorded before CRL regeneration, so a slot conflict
returns an error after the revocation record is durable. The issuer certificate must be obtained
from trusted configuration and have the critical MTC capability and CRL
signing usage. The public CRL endpoint may serve the stored DER. A successful
cryptographic validation does not authorize an application operation.
`authority.CheckMTCExistingCertificateForLifecycle` checks proof, chain,
revocation and provisioner renewal policy before a later renew or rekey flow;
the caller must still verify possession of the old key and any new CSR.

For ACME revocation, the issuing account or certificate key must pass the
ordinary ACME authorization checks. The MTC issuer then compares the exact
certificate DER to both the authority record and its completed log record.
When `GenerateOnRevoke` is enabled, the configured CA certificate is checked
against the MTC CRL signing key before writing the revocation; the MTC direct
CRL writer is used afterward. A missing MTC issuer fails before revocation,
without reverting to the classical CRL writer. As with the classical path,
an I/O failure during CRL generation can occur after the revocation record
was written. The complete HTTP/JWS path and runtime issuer configuration
require their own integration qualification.

The log entry can reveal subject names, SANs, and issuance activity. The
initial distribution policy is private: entry and monitoring access requires
authentication and authorization, and the mirror receives entries within the
declared trust domain. A public distribution policy requires an explicit
operator decision about that disclosure before activation. The entry format
is not redacted or encrypted by this package. No public MTC distribution
service is activated here.

Public C2SP CA and mirror prefixes may be an HTTPS origin without a path or
an origin followed by a nontrailing, normalized path. The public policy,
certificate extension and client require lowercase host names without a final
dot, and reject an empty port, explicit port 443 and nonminimal decimal port
numbers. A CRL URL requires a resource path. Policies pinned with a now
rejected URL spelling fail closed; a replacement public policy must be pinned
out of band before use. If any URL in the CA certificate's C2SP extension has
a rejected spelling, replacing the policy alone does not suffice: the CA
certificate must be reissued with a valid extension. A noncanonical configured
prefix may be reported at CA startup as a missing matching C2SP extension.
Different URL strings do not establish independent CA and mirror hosts: the
operator must verify their deployment and DNS destinations separately.

`certificate.DefaultLimits()` selects a 256 KiB ceiling for a CSR or
certificate, consistent with the effective Go TLS Certificate message limit
used by this project. Its 16 KiB proof ceiling accommodates two ML-DSA-44
signatures, a path at the maximum MTC log size, and the 4 KiB extension
budget. It permits at most two cosignatures and eight extensions. Each value
is a configurable policy limit, not a normative maximum of the format.
Oversized input is rejected before signature verification. Callers must
qualify any changed limits against their transport and resource budget.

## Failures and recovery

Opening a store with the wrong origin, a conflicting checkpoint, corrupt
state, a missing independent guard, or a divergent restored domain fails
closed. `worker.Step` reports an error rather than advancing publication.
Retry an uncertain operation only with the same request ID and candidate.
Capacity exhaustion in the guard blocks new reservations; increase its
configured capacity without deleting prior reservations. Inspect all domain
states and signed checkpoints before restoring from backups. A simultaneous
rollback of every independent domain cannot be detected by local comparison
alone; external monitors and backup controls are needed.

The C2SP monitoring and submission protocols are versioned independently of
the private RPC. The `mtctls` transport can negotiate an MTC trust anchor on
TLS 1.3. `certificate.VerifyTLSStandalonePeer` and
`certificate.VerifyTLSLandmarkRelativePeer` bind the locally requested anchor
to the peer's MTC proof in `mtctls.Config.VerifyConnection`. The caller must
supply an independently configured trust policy with the current validation
time and, for a relative certificate, an authenticated trusted subtree.
Standalone paths request the CA ID. Landmark-relative paths request the exact
landmark ID `caID.1.logNumber.landmarkNumber` from the authenticated subtree;
using the CA ID for a relative path is refused.
These functions validate a certificate, not an ACME account or an application
operation. Applications use `mtctls` for MTC end entities; the CA and ACME
endpoints retain their separate classical service TLS identities.

## Landmark-relative certificates and private distribution

The CA journal allocates landmark zero implicitly with the first nonempty
published tree. `landmark.Manager` is a caller-supervised loop that allocates
later landmarks only after a CA-and-mirror checkpoint is published. The
configured cadence is a minimum interval, not a preallocation or a promise
of emission latency. The expiration covers the actual `notAfter` of every
newly included certificate. The two subtrees of each landmark interval are
derived from the stored Merkle nodes. An entry uses the first landmark whose
tree size exceeds its index. If that landmark is absent or expired, the
relative form is unavailable; callers may separately choose an existing
standalone certificate according to application policy. No automatic format
fallback occurs.

`issuer.CompleteLandmarkRelative` reuses the durable TBS and log entry of an
already completed standalone request. Its proof carries no subtree
cosignatures. `certificate.VerifyLandmarkRelative` takes an opaque
`TrustedSubtree` created by `AuthenticateLandmarkSubtree`: the latter verifies
the CA and mirror signatures on the same checkpoint and a Merkle consistency
proof before trusting the exact log, interval, and hash. The relative
validator applies the same name, purpose, chain, validity and revocation
checks as standalone validation. Neither validator fetches trust roots or
CRLs implicitly.

`transport.NewPrivateC2SPDistributionHandler` serves the C2SP checkpoint,
hash tiles, entry bundles and landmarks under `/<log number>/` after verifying
the exact TLS client certificate fingerprint against a per-log read allowlist.
It creates no listener and has independent configurable limits for response
bytes, concurrency and active landmarks. The initial mode is private; the
entry bundles can reveal names, SANs and issuance activity. Mount the handler
only on a TLS service with verified client certificates and configured read,
write and idle deadlines. The earlier mirror-submission handler belongs on a
separate restricted plane and is not a substitute for the private reader.

`transport.DistributionClient` uses a pinned HTTPS destination, no proxy or
redirects, verified TLS roots and a client certificate. It verifies the
checkpoint cosignatures, strictly parses landmarks, obtains the necessary
hash tiles and reconstructs the subtree and consistency proof locally. The
tile reader uses the already pinned `golang.org/x/mod/sumdb/tlog` module for
authenticated tile loading. Its network requests, response sizes and active
landmark count are bounded by caller-supplied values. The CA and mirror
checkpoint signatures must both be within `MaxCheckpointAge` and
`MaxFutureSkew` of the local clock. Those values are required and configured
by the caller; a zero age rejects the operation. `MaxPolicyBytes` bounds parsing
of the authenticated configuration before JSON allocation. It also requires
an open `truststate.Store` with the identity returned by
`certificate.TrustStateIdentity`. That identity binds the CA ID, log number,
mirror ID and both cosigner keys. The store retains the last accepted tree
size and root in two restoration domains; a new checkpoint needs a Merkle
consistency proof from that tree. A missing, malformed, stale or inconsistent
resource is refused. The configuration and high-water files must be backed
up and restored independently. Changing cosigner keys requires a distinct
trust-state identity and deliberate trust bootstrap. `FetchTrustedSubtree`
derives validation inputs from the current durable policy and returns an
opaque handle. Its `Verify` method refuses a policy update between fetching
and verifying, then applies the current X.509, name, purpose and revocation
rules. The earlier API that accepted a separate `certificate.Trust` for
distributed validation has been replaced by this handle.

The trust-update channel is separate from C2SP distribution.
`transport.NewPrivateTrustUpdateHandler` serves a versioned trust payload
only to one configured mTLS reader fingerprint. The payload is canonical JSON
`TrustPolicy` format 1, encoded with `EncodeTrustPolicy`, with exact DER trust
anchors for PKIX. `TrustUpdateClient` parses the complete policy and checks
its CA, log, mirror and key identity before accepting an update. Bootstrap
uses `ValidateTrustPolicyForIdentity(identity, maxBytes)` and an independently
obtained digest. The update response is limited by `ClientOptions.MaxResponseBytes`.
`truststate.Store` keeps the payload and the high-water version/digest in two
distinct restoration domains. The MTC CA uses two `nosql` stores of its
configured authority driver for these domains; the standalone library
`truststate.Open` remains available for direct bbolt files. A
durable domain role distinguishes the configuration from its anchor and
refuses two handles that reach the same logical store, including aliases of
one SQL data source. A
policy payload may contain at most 4 MiB minus 40 bytes; the remaining
40 bytes hold the persisted version and digest. SQL deployments prepare the
trust table in each store before opening the service, using
`truststate.ValueRequirement` to check the physical value capacity. MySQL
also checks packet capacity at open. Initial bootstrap requires
an independently obtained exact payload digest. A restored configuration,
missing anchor, lower version or same-version substitution is refused.
An interrupted update may be replayed at the same version and digest. If
both domains are restored together to a matching older version, local state
cannot detect the rollback. The update channel must remain disabled until
the deployment's residual risk has been explicitly decided. No private
signature key or other protected key storage is introduced by this code.

The ACME client method `ca.ACMEClient.FetchMTCBundle(endpoint, maxBytes)`
requests the certificate representation with `CERTIFICATE PROPERTIES` by a
signed POST-as-GET. The endpoint must be HTTPS on the account directory's
origin or an explicitly configured `AllowedOrigins` entry and `maxBytes` must be a positive encoded-response limit supplied by
the caller. A `202` response returns a positive `RetryAfter` without a
certificate; a successful response returns the bounded PEM bundle, parsed
property ID and groups, and any optional alternative URL on an approved origin. These
values are transport data, not proof of trust. The caller must validate the
certificate using an independent MTC trust policy before relying on it.
`FetchMTCBundleContext(ctx, endpoint, maxBytes)` lets the caller cancel the
request. HTTP 408, 429 and 5xx read failures return `MTCReadHTTPError` with
status, temporary classification and a parsed `RetryAfter` value; a lost
signed POST, a redirect or an interrupted response body can return
`ACMEMutationOutcomeUncertainError`.
Neither error proves that the certificate is unavailable.

`ca.ACMEClient.FetchMTCOrder(endpoint, maxBytes)` reads an existing order by
signed POST-as-GET. The account is reopened with its original private key and
account URL through `OpenACMEClientWithAccountKey`; this operation does not
register a replacement account. The order and certificate URLs must be HTTPS
on the ACME directory origin or an explicitly approved origin.
`FetchMTCOrderContext(ctx, endpoint, maxBytes)` lets the caller cancel an
in-flight read. Signed retrieval requests do not follow HTTP
redirects, and their response bodies are bounded before decoding. A returned
order and its certificate URL are still untrusted transport data.

`bigfoot certificate retrieve-mtc` accepts the directory URL, existing
account URL, locally held account key file, order URL and a new output path.
It also requires `--root` for the ACME service TLS connection and
`--trust-policy` for independent MTC verification. It retrieves a completed
standalone order and verifies its proof before creating the output file. A
processing order can be retried with the same account and order URL. The
command does not create an account or initiate an order. The output path
must not exist. `--representation landmark-relative` instead follows the
same order's ACME alternate link and validates the relative form using the
durable trust state and either private mTLS distribution or the pinned
public distribution selected by `--public`. See the [CLI MTC guide](../../cli/docs/mtc.md)
for the required options. There is no fallback to standalone.
The default response bounds are 1 MiB for the encoded order, 256 KiB for the
account key and trust policy, and a certificate bundle bound derived from the
trust policy. `--max-order-bytes`, `--max-account-key-bytes`,
`--max-policy-bytes` and `--max-input-bytes` select positive limits in bytes;
zero for `--max-input-bytes` selects the derived bound. The account key stays
under the caller's custody and is not copied to project storage.

`bigfoot certificate issue-mtc` starts a separate, deferred ACME issuance.
Bigfoot CA requires Go 1.27.5 or a newer qualified toolchain so the same CLI
can validate the MTC certificate during retrieval.
Its four arguments are the ACME directory URL, an existing local account
private key, a signed CSR file, and a new receipt file. `--root` supplies the
explicit TLS root; HTTP-01 uses a standalone listener on port 80 by default
or `--webroot` when the caller operates a web server. The command creates or
reuses the account, creates the order, writes a versioned receipt containing
the directory, account and order URLs, validates HTTP-01, and finalizes the
CSR. The receipt contains no private key and remains on disk if authorization
or finalization fails, so its presence alone does not mean that a certificate
was issued. The caller keeps the original account key and later passes the
receipt URLs to `retrieve-mtc`; a pending certificate is not treated as a
failure of the MTC issuer. The default bounds are 256 KiB for the encoded
account key and CSR files and 1 MiB for an encoded order response. The
`--max-account-key-bytes`, `--max-csr-bytes` and `--max-order-bytes` flags
replace these positive byte limits. A CSR must contain DNS or IP SANs and
have a valid signature; email, URI and wildcard identifiers are refused by
this HTTP-01 command. The order and finalize URLs are constrained to the
ACME directory origin before signed MTC requests are sent. This CLI path
does not configure an MTC CA or enable a TLS MTC peer.

`bigfoot certificate revoke-mtc` accepts an ACME directory URL, its existing
account URL, the caller's account key file and the certificate file.
Standalone is the default. Select `--representation landmark-relative`
to authenticate a relative proof with a trusted subtree. `--root` selects
the ACME TLS root and `--trust-policy` supplies the
independent MTC validation policy. The CLI verifies the exact certificate
and Merkle proof before reopening the account and submitting its DER to the
ACME revocation endpoint. The issuer still checks account and provisioner
authorization. `--reason` optionally selects an RFC 5280 reason code; the
default leaves this choice to the server. The policy, account key and
certificate input limits are configurable using `--max-policy-bytes`,
`--max-account-key-bytes` and `--max-input-bytes`; the last defaults to a
bound derived from the trust policy. The command uses the existing account.
The two representations refer to the same issuance. Verify the revocation
record and CRL publication separately. See the [revocation examples](../../cli/docs/mtc.md#revoke-an-mtc)
for the private and public readers, trust inputs and separate TLS identities.

The local MTC CA configuration is described in [LABORATORY_CA.md](LABORATORY_CA.md).
The [mirror replacement guide](MIRROR_CHANGE.md) covers a stopped-writer
change of mirror identity, explicit trust updates and observation of a lost
preparation result while retaining the CA ID and journal.

The [MTC HTTPS demonstration server](../cmd/mtc-https-demo/README.md)
preloads standalone and landmark-relative forms of one issuance and serves a
static page over TLS 1.3 and HTTP/1.1. Its documentation covers Linux build,
operator inputs, handshake measurements and the separate Chromium check.

### ACME certificate chains

When an MTC CA has a configured X.509 issuer, both standalone and
landmark-relative downloads include that exact issuer after the leaf.
A log using direct-key trust internally may store only the issued leaf.
The download handler then supplies the issuer validated at service startup.
An inconsistent issuer name or a different stored issuer fails the download.
This does not change the issued record or install trust in clients.

### Public ACME deployments and lifetime controls

Set `publicDNSOnly` on an ACME provisioner with an explicit list of
`http-01` and/or `dns-01` challenges. When enabled, only registrable
ASCII DNS names under recognized ICANN TLDs are eligible. HTTP validation
checks each destination, including redirects, dials resolved public
addresses directly on ports 80 or 443, verifies HTTPS normally, and limits
the response body to 4096 bytes. DNS challenges use absolute TXT lookups.
Private deployments retain their existing behavior by default. Configure
`caaIdentities` and a resolver separately for CAA enforcement.

The optional `mtc.certificateValidityMonths` (1â€“12, zero disables) uses
calendar months from the effective UTC start, including backdating. If the
target month is shorter the last day is used. Requests for a different end
date or a term exceeding the MTC issuer lifetime fail. The ACME provisioner
must permit the longest term in its signing claims, e.g. 2208 hours for
three months. Renew the CA before a full term can no longer be issued.
This setting is independent of the landmark lifetime floor.

With `mtc.serviceTLSUntilIssuerExpiry` enabled, the locally issued API and
ACME service certificate expires with the HTTPS issuing intermediate.
The listener does not periodically re-sign it. Use a local SoftCAS issuer
and replace the chain before expiry. The option is off by default. Mirror,
distribution and coordination identities are provisioned separately.
