# Inspect X.509 dependencies locally

`bigfoot ca inventory` reads an initialized issuance registry while its
writers are stopped. It produces a local report from the registry and an
optional observation file supplied by the operator. It never contacts a
client, opens a signing key, changes trust, acknowledges delivery or grants
permission to retire a key. The X.509 mode does not inspect MTC journals; select `--mtc-config` for the separate MTC report.

Use the registry's existing site directory and the canonical public
`registry.json` binding retained and approved by the operator. This is not
the general `ca.json`, an arbitrary authority database or a new initialization
target. The command checks the binding against the existing site markers
and database and takes the existing exclusive owner lock. Stop all writers
and retain control of the directory and its ancestors.

```sh
bigfoot ca inventory \
  --registry-dir /var/lib/bigfoot-ca/issuance-registry \
  --registry-config /etc/bigfoot-ca/registry.json
```

Add `--json` for all public certificate, effect, TLS and CRL fields. Public
digests in JSON and text are lowercase hexadecimal strings, directly usable
in the observation file and with `--retire-key`. The SDK retains its binary
digest types; the command's output view does not change stored encodings.
Certificate DER fingerprints and canonical key
identities are different values. Composite component identities are also
reported; a path depends on a selected component as well as on the full key.

The snapshot separates reserved, uncertain, issued and rejected operations.
Only a verified original receipt supplies a leaf. A recorded adapter release
does not prove reception by a client; an absent delivery value means there
is no such observation. A durable revocation and its confirmed CRL coverage
are separate fields. The CRL update times remain visible even if the retained
publication is expired. `CurrentCRLs[].AtReport` distinguishes `unknown`,
`not-yet-valid`, `within-validity` and `expired` at the report instant; an
expired list is never labeled current. Historical revocation coverage remains
a separate fact. These fields do not prove downstream cache state.

## Supply observations

The observation file is schema 1 JSON with exact, case-sensitive field names.
Unknown or duplicate fields, null values, trailing data and malformed references
are rejected. Client and use identifiers are opaque labels of 1–128 ASCII
letters, digits, `.`, `_`, `:` or `-`; avoid personal information. An explicitly
unobserved client has an empty array:

```json
{
  "schema": 1,
  "authority": "00000000-0000-4000-8000-000000000001",
  "clients": [
    {"id": "client-a", "observations": []}
  ]
}
```

Replace the example UUID with the exact authority UUID. Each observation has
`use`, `purpose`, `observedAt` (RFC3339) and `evidenceSHA256` (64 lowercase hex
characters identifying the retained trace). The report does not authenticate
the trace or independently repeat its handshake. Protect the original evidence
and establish its provenance before relying on the report.

| Purpose | Required details |
|---|---|
| `enrollment` | `certificate` with `issuance`, `chainSHA256` and `anchorKeySHA256`. |
| `tls-server` | The same `certificate`, plus `tls`. The client accepted the server chain. |
| `tls-client` | The same `certificate`, plus `tls`. The server accepted the client chain. |
| `crl` | `crl` with `scopeSHA256`, `derSHA256`, `chainSHA256` and `anchorKeySHA256`. |

Certificate `chainSHA256` lists the exact leaf-to-anchor DER fingerprints
selected in the trace. CRL chains run from the CRL issuer to the selected
anchor. `anchorKeySHA256` is the canonical material identity of that anchor,
not a list of available roots. The certificate issuance and complete path must
match the authorized inventory; a CRL must match the retained confirmed
publication. A different archived path of the same issuer generation can
be selected after recertification without a new leaf or CRL signature.
`SelectedPath` identifies that observed path independently of the issuance
or publication path. This is a metadata correlation, not independent
cryptographic validation of the supplied client trace. Unknown, foreign,
truncated and mismatched references fail the
whole report. Importing an observation does not add a path or grant trust.

`tls` records numeric wire identifiers: `version` (`771` for TLS 1.2 or `772`
for TLS 1.3), `cipherSuite`, `group`, `peerSignature` and `localSignature`.
The last two describe CertificateVerify observations from the observer's
perspective. Zero signature fields mean not observed. They do not imply
classical or post-quantum authentication. Certificate signature OIDs are
reported separately. Use two observations for the two mTLS directions.

```sh
bigfoot ca inventory \
  --registry-dir /var/lib/bigfoot-ca/issuance-registry \
  --registry-config /etc/bigfoot-ca/registry.json \
  --observations observations.json \
  --retire-key "$CANONICAL_KEY_SHA256" --json > inventory-report.json
```

Repeat `--retire-key` for up to 256 known keys. A missing key identity is an
error, not evidence of harmless retirement. The report retains every ancestor:
an ML-DSA or SLH-DSA leaf under an ECDSA issuer or anchor still depends on that
classical key. An archived but unobserved alternative is not reported as an
accepted alternative. Observed alternatives are grouped by the same client,
use and verification direction, with their original evidence references and
dates. Chains outside their certificate validity period at the observation
time are excluded from alternatives but remain visible in the observations.
Each alternative carries `EvidenceSHA256`, `ObservedAt` and
`AnchorAvailable`. An unavailable local anchor is explicitly marked; its
historical observation does not imply a presently usable local path.
They are historical observations, not an assurance of current
interchangeability or completeness of the client population.

A CRL observation with a known scope and archived issuer path remains in the
report after another publication. `CRLStatus.DERCurrent=false` means the
snapshot cannot confirm its DER; its list validity is `unknown`. This is
still an operator-supplied claim, not a verified historical publication.
For matching current DER, validity is reported both at `observedAt` and
`AsOf`. `ChainWithinValidityAtObservation` checks the recorded certificate
dates without authenticating the trace. `AnchorAvailable` means the exact
anchor certificate is present in this registry's approved anchor inventory;
it does not assert that any client currently trusts it.

The text report lists affected keys, selected paths, issuance identities and
states, durable revocation and historical CRL coverage, adapter delivery,
CRL scopes and observed or unknown directions separately for each declared
client and use. Unlisted uses remain unknown. `DependentIssuances` lists
issued certificates whose original recorded path or leaf depends on a selected
retirement key, whether or not a client observation exists. Revoked certificates
remain in that dependency list; their revocation and coverage are separate facts.
Only actual issued leaves appear in `Unobserved`. A reserved or uncertain
operation is shown as such in the inventory, not as an unobserved certificate.
`PotentialDependentIssuances` separately identifies uncertain effects whose
recorded issuer path depends on the selected keys. Their missing leaf is not
proof that no certificate exists. The result remains unknown; neither
inspection nor restart repeats the operation or fabricates a revocation.
Review this uncertainty before retirement. This list covers the known issuer
path, not unknown leaf material.
In JSON, an empty `RetirementKeys` array means dependencies were not
evaluated; the two null dependency lists then convey no dependency result.
With a nonempty `RetirementKeys` array, a null dependency list means no
dependency of that list's kind was found for the selected keys. This remains
a bounded inventory result, not an authorization to retire a key.

Retirement selection is by canonical key material or component, not by an
algorithm name. A certificate signature depends on its issuer's key, which
is represented in the chain.

## Bounds and errors

Defaults are 100,000 visited registry rows including reference lookups,
64 MiB of selected decoding work, a 4 MiB observation file and a 300-second
supervision deadline. Change these with `--max-read-rows`, `--max-read-bytes`,
`--max-observation-bytes` and `--timeout`. The observation format has ceilings
of 64 MiB, 4,096 declared clients and 16,384 observations. These are input
bounds, not a production performance guarantee.

The read budget is deterministic for a fixed snapshot. Row cost is the number
of walked keys plus validating point lookups. Byte cost is all key bytes,
plus values decoded directly during the walk (anchors and archived paths),
plus values from validating point reads. Unrelated walked values are not
charged a second time; each record still has the registry's own size bound.
Shared dependencies read again are charged again. Size a run with
`max-read-rows >= walked keys + point lookups` and
`max-read-bytes >= sum(charged key bytes + selected value bytes)`.
There is no fixed certificate-count capacity: chain length, algorithm and
retained audit history change these costs. A successful report exposes
`Inventory.ReadCost`. A failure reports the dimension, configured limit,
consumed budget and next required cost, without record contents. Raising a
limit is an explicit operator choice; the tool never silently truncates.
The report time defaults to
the current time; `--as-of` pins it for a repeatable comparison and rejects
observations in its future. It does not impose an implicit freshness policy.

All command inputs are explicit flags, without environment or saved-default
fallbacks. Local input files must be regular files. A busy, missing, corrupt,
foreign or mismatched registry, invalid file, read limit or cancelled read
returns an error without a partial successful report or database mutation.
Observation errors include a stable code and one-based client and observation
positions (zero means document-level), without echoing labels or file contents.
Document codes include `schema`, `authority-syntax`, `client-limit`,
`observation-limit`, `retirement-key-invalid` and `retirement-key-limit`.
Observation field codes include `time`, `use`, `digest`, `chain`,
`issuance`, `purpose` and `tls`. Invalid report dates use `report-time`.
Reference and decoding codes are `retirement-key-unknown`, `invalid-client`,
`invalid-json`, `authority-mismatch`, `time-after-report`,
`issuance-not-issued`, `path-not-recorded`, `certificate-chain-mismatch`,
`crl-scope-unknown` and `crl-chain-mismatch`. Retirement parsing in the CLI
uses the same `retirement-key-invalid` and `retirement-key-limit` diagnostics
as the local SDK parser.
SDK callers can use `errors.As` with `InventoryObservationError` or
`InventoryLimitError`, and `errors.Is` with the original registry sentinel.

Check the exit status before using redirected output; a failed output write
can leave a partial file. Protect reports under the local inventory access
and retention policy. The report omits principal/account bindings, request
proofs, provider references, private keys, tokens, subject names and addresses.

SDK callers use `Store.Inventory`, `Store.InventoryReport`,
`InspectInventory`, `InspectInventoryReport`, `ReadInventoryObservations`
`ReadInventoryConfiguration` and `ParseInventoryRetirementKeys`.
The retirement parser accepts up to 256 distinct lowercase hexadecimal digests,
returns no partial selection on invalid input, and does not check store
membership; report creation checks membership separately.
These are local operations: the caller
must authorize access to the store and observation scope. The offline forms
enforce the existing site owner lock and independently pinned configuration.
There is no HTTP endpoint for this local inventory operation.


## MTC authority inventory

```sh
bigfoot ca inventory --mtc-config /etc/bigfoot-ca/config/ca.json --json
```

Stop every writer to the authority store first, including every instance using
a shared nosql store. The report opens only the existing authority store through
nosql, read-only for local drivers. No private key, signer, mirror endpoint or
trust-generation store is opened. The configured role must match the stored
role. A missing store, inconsistent identity, corrupt record or exceeded bound
fails the command; the report neither initializes nor repairs the store.

The `kind: "mtc"` report contains the authority UUID, CA ID, public CA-key hash,
current/configured journal numbers, and per-journal mirror identity/key hash,
entry head, durable checkpoint, presence/hash of the stored checkpoint note,
pending-checkpoint indicator and landmark metadata. Closed journals retain their
original mirror identity. A checkpoint record is not a claim of current
publication confirmation, freshness or client acceptance. Landmark metadata does
not make a subtree trusted. Reader trust is inspected separately with
`certificate mtc-trust-anchors`.

`--max-read-rows` bounds the sum of journals and landmark records (including the
expired predecessor returned by the journal). `--max-read-bytes` bounds the JSON
report and cannot exceed 64 MiB. An excess fails rather than truncating the
inventory. `--as-of` selects the time used for landmark metadata; it does not
change any record or confer freshness. The default supervision and file-lock
bound is 300 seconds. X.509 registry, observation and retirement options cannot
be combined with `--mtc-config`. No remote inventory/admin route is added.

## Online certificate inventory

The local report and the [certificate group inventory](population-filters.md)
have different inputs. Authorized administrators can query the latter with
`bigfoot ca group search`, [`bigfoot ca crypto inventory`](population-administration.md#find-individual-certificates)
and `bigfoot ca crypto impact`. The inventory reads
verified results in the selected authority. It excludes pending work, uncertain
effects without a receipt, third-party leaves and fleet discovery. A key shared
by multiple certificates can yield multiple rows. Deduplication uses the
SHA-256 of each complete DER certificate. Check `complete`, `uncertain` and
`indeterminate` before interpreting totals or projecting an end date.

Use the returned cursor with the same query. Start a fresh observation on
a conflict. Retain reports under the same access controls as certificate
identifiers and membership records.
