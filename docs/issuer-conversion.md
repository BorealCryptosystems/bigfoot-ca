# Offline conversion into an issuer registry

`bigfoot ca issuer conversion` connects the local conversion SDK to an
operator-controlled workflow. It converts a frozen local **0.4.0** authority
store into a previously absent issuer registry. It does not migrate 0.3.x,
convert a live store, activate an issuer, or restore a damaged deployment.
Source engines are bbolt, Badger v1 and Badger v2, accessed through nosql.
PostgreSQL and MySQL are not local conversion sources.

Stop all writers before taking the source copy. Control the source, working
directory, manifests, key files, report and every ancestor throughout the
operation. Independently protect the freeze decision, original inventory,
approved mapping and report. Source records may contain credentials; keep
both the source and temporary copies private.

The existing key uses the same explicit `local`, `softkms` or `pkcs11` selection
as issuer initialization. No hardware is required. Composite protection remains
one encrypted local composite key or both components in the same KMS instance,
without mixed providers, individual component reuse or simple-signature fallback.
Conversion signs only the existing possession challenge. It creates no key,
CSR, certificate or CRL.

## Inspect and approve

Compute the file-set seal without opening a database driver:

```sh
bigfoot ca issuer conversion seal /srv/frozen/authority.db --offline \
  --engine bbolt --max-files 64 --max-bytes 67108864
```

For Badger, supply the directory containing both tables and value logs. Positive
bounds limit physical file count and total bytes. These example values are not
capacity recommendations. JSON output contains `Seal`, a 32-element byte array.
Verify and retain it independently before pinning it in the manifest. A digest
does not prove that writers stopped. An RA source also requires its separately
frozen witness; compute that seal using `--engine bbolt`.

The strict JSON manifest represents `ca.IssuerConversionFile`:

| Field | Content |
| --- | --- |
| `source` | `conversion.Source`, described below |
| `publicKeyFile` | Absolute path to one existing issuing key's `PUBLIC KEY` PEM |
| `key` | Exactly one provider selection; optional `keyRef` must match it |
| `tokenManagers` | Existing PKCS#11 manager definitions when selected |
| `otherRoles` | Complete public SPKI inventory of other managed roles, explicitly `[]` when empty |
| `plan` | Independently approved `conversion.Plan`; omit for initial inspection |

A local key selection is
`{"local":{"reference":"/srv/keys/issuer.pem","passwordFile":"/srv/keys/password"}}`.
Use `softkms` instead of `local` to select that manager. Neither passwords nor
private key bytes belong in the manifest.

`source` preserves the SDK field names: `Path`, `Engine`, `Format`, `Freeze`,
`Seal`, `Limits`, `WorkDir`, `WitnessPath`, `WitnessSeal`, `IssuerPEM`, `Admin`.
`Format` must be `"0.4.0"`. `WorkDir` is a private directory outside the source.
`Freeze` identifies independently retained evidence that writers stopped.
`IssuerPEM` contains the original public certificate bundle. Supply witness path
and seal together when required. An administrative store requires `AdminEvidence`
binding the exact inventory to a separate custody decision. These references
are not authorization credentials.

`Limits` contains positive `MaxFiles`, `MaxRows` and `MaxBytes`. Rows include
table markers. Bytes separately bound physical copies and logical keys and
values, per store including the witness. Binary slices such as PEM or DER use
JSON base64; digest arrays contain 32 byte values; UUIDs are canonical strings.
Unknown fields, duplicate keys including case aliases, and excessive nesting
are refused.

```sh
bigfoot ca issuer conversion inspect /srv/conversion/manifest.json --offline \
  --max-input-bytes 4194304 --timeout 300s
```

The positive input bound applies to the complete manifest, independently of
store limits. Output contains `Inventory`, `Orders`, `KeyRef` and `PublicKey`.
`KeyRef` identifies the provider; inspection does not prove possession. Unknown
or contradictory inventory prevents conversion. Inspect both JSON and exit
status: an inventory is not an approval even when inspection succeeds.

Add the independently approved `plan`, preserving the SDK field names:

- `Inventory`, `Authority`, `Approval` and `Configuration` bind the source,
  canonical authority UUID, independent mapping approval and target configuration.
- `CSR` contains an existing signed DER request for the selected key.
- `Issuers` records every historical path, anchor first and issuing CA last,
  its generation, key reference, authenticated validation time, CRL scope and
  last consumed number. The first entry is the original active issuer. Its
  `KeyRef` must match inspection; its public key and CSR must match
  `publicKeyFile`. No approved value is silently replaced.
- `Leaves` assigns every exact leaf to its historical path, principal, profile,
  operation, predecessor when applicable, and independently verified evidence.
- `Orders` provides historical order decisions where required. An uncertain
  effect cannot be invalidated or reassigned merely because a receipt is missing.

The SDK types `conversion.Plan`, `Issuer`, `LeafBinding`, `OrderDecision` and
`AdminEvidence` define the records. Inspection does not generate approval or
infer unavailable historical attribution. Incomplete evidence prevents cutover.

## Apply and retain the result

```sh
bigfoot ca issuer conversion apply /srv/conversion/manifest.json --offline \
  --max-input-bytes 4194304 --registry-dir /srv/converted-registry \
  --report /srv/conversion/result.json --timeout 300s
```

The absolute, normalized target must not exist. The report must be new and
outside the source, witness and target. The command reserves it before conversion
and synchronizes the result before printing JSON. Neither existing path is
overwritten. Reports contain public inventories and references, not credentials,
tokens or private keys. Keep operational metadata protected.

On success, `Config` is the configuration of the sealed, independently reopened
registry. Retain that JSON object separately as the pinned configuration used
by other issuer commands. `Before`, `After`, `Orders` and `ACME` identify the
reconciled contents and archives. No fresh CRL is published and no service
revision is activated by conversion.

A nonzero exit can follow durable cutover or a completed report write. Failed
standard output does not undo conversion. Read the retained report and preserve
the target and frozen evidence. A zero-valued `Config` in an error report is not
proof that cutover did not happen. Do not repeat conversion against that target,
reopen the original for writing, or delete uncertain evidence. An interrupted,
demonstrably unsealed target cannot be continued; after resolving the evidence,
conversion requires a different, unused target.

All commands default to a positive 300-second context deadline checked between
stages. It cannot interrupt synchronous file copies or provider calls and is not
a completion-time guarantee. SDK equivalents are `conversion.SourceSeal`,
`ca.InspectIssuerConversion` and `ca.ConvertIssuerRegistry`; embedding callers
own durable output persistence. `conversion.Inspect`, `InspectOrders` and
`Convert` remain available for local integrations.

## Opening existing issuer data

No conversion of existing issuer receipts is required to use
[certificate groups](population-administration.md). An older receipt in
the `all` scope projects to the protected default. A provable named binding
has a stable identifier scoped by authority, protocol, provisioner digest
and original name. A name collision, reserved name or UUID spelling is
disambiguated with `legacy-<uuid>`. Review the binding in `ca group list`.
Historical groups start disabled for new assignments. Explicitly review and
enable each destination before relying on it for new memberships.

New certificates without an explicit group go to the default subject to
authorization, even for a principal in a named access list. Imported
certificates keep their historical revocation obligations and are excluded
from group movement. Preserve a verified backup before the first change.
Use readers that understand paged objects and group decisions throughout.
Rolling back the executable alone after activation is unsafe. Do not restore
an older snapshot over newer issuance, revocation or compromise evidence.
