# Inspect X.509 dependencies locally

`bigfoot ca inventory` reads an initialized issuance registry while its
writers are stopped. It produces a local report from the registry and an
optional observation file supplied by the operator. It never contacts a
client, opens a signing key, changes trust, acknowledges delivery or grants
permission to retire a key. It does not inspect MTC journals.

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
digests in JSON follow the registry SDK's 32-byte array representation. The
text output prints canonical key identities as lowercase hexadecimal strings
for use with `--retire-key`. Certificate DER fingerprints and canonical key
identities are different values. Composite component identities are also
reported; a path depends on a selected component as well as on the full key.

The snapshot separates reserved, uncertain, issued and rejected operations.
Only a verified original receipt supplies a leaf. A recorded adapter release
does not prove reception by a client; an absent delivery value means there
is no such observation. A durable revocation and its confirmed CRL coverage
are separate fields. The CRL update times remain visible even if the retained
publication is expired. They do not prove the state of every downstream cache.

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
dates. They are historical observations, not an assurance of current
interchangeability or completeness of the client population.

## Bounds and errors

Defaults are 100,000 visited registry rows including reference lookups,
64 MiB of inventory record reads, a 4 MiB observation file and a 300-second
supervision deadline. Change these with `--max-read-rows`, `--max-read-bytes`,
`--max-observation-bytes` and `--timeout`. The observation format has ceilings
of 64 MiB, 4,096 declared clients and 16,384 observations. These are input
bounds, not a production performance guarantee. The report time defaults to
the current time; `--as-of` pins it for a repeatable comparison and rejects
observations in its future. It does not impose an implicit freshness policy.

All command inputs are explicit flags, without environment or saved-default
fallbacks. Local input files must be regular files. A busy, missing, corrupt,
foreign or mismatched registry, invalid file, read limit or cancelled read
returns an error without a partial successful report or database mutation.
Check the exit status before using redirected output; a failed output write
can leave a partial file. Protect reports under the local inventory access
and retention policy. The report omits principal/account bindings, request
proofs, provider references, private keys, tokens, subject names and addresses.

SDK callers use `Store.Inventory`, `Store.InventoryReport`,
`InspectInventory`, `InspectInventoryReport`, `ReadInventoryObservations`
and `ReadInventoryConfiguration`. These are local operations: the caller
must authorize access to the store and observation scope. The offline forms
enforce the existing site owner lock and independently pinned configuration.
There is no HTTP endpoint for this local inventory operation.
