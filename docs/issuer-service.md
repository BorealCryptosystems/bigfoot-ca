# Starting a prepared issuer registry

For a stopped pre-registry 0.4.0 authority, follow the
[offline conversion workflow](issuer-conversion.md) before preparing service
activation. Conversion is local and does not activate an issuer.

Before preparing a revision that reuses an issuer distinguished name with a
different key, follow the [local continuity dossier workflow](issuer-continuity.md).
Its evidence must bind that exact proposed revision; preparation grants no
signing or activation rights.

Use `bigfoot-ca --issuer-runtime` to serve an existing, approved issuer
revision. Preparation and approval must already be complete. This command
does not create a registry, select its current revision automatically,
repair a publication or repeat an interrupted PKI operation.

```sh
bigfoot-ca /etc/bigfoot-ca/ca.json \
  --issuer-runtime=/etc/bigfoot-ca/issuer-runtime.json \
  --password-file=/etc/bigfoot-ca/service-password
```

For the first creation of the separate authority database, follow the
[local authority store procedure](local-authority-store.md) and add
`--initialize-local-store` once. This flag does not initialize the issuer
registry. Omit it on subsequent starts.

## Service configuration

`ca.json` must contain the approved `issuers` and `issuerBindings` selection,
its canonical `authority.authorityId`, the issuing trust anchors in `root`,
the authority database, enabled CRL service and the listener configuration.
The complete selection must match the approved revision exactly. An explicit
selection cannot be mixed with `crt`, `key`, `kms`, `authority.x509Profile`
or the single-issuer retirement selector.

Configure `serviceTLS.cert`, `serviceTLS.key` and `serviceTLS.root` for a
separate HTTPS identity. `--password-file` decrypts its key. The service checks
its chain, configured names and separation from the issuing keys. A missing
or invalid identity is an error; it is not replaced by a generated certificate.
The server does not open a second, historical CA key in this mode.

## Local runtime file

The local provisioning caller retains the registry configuration and the
approved revision independently of the registry. It can encode
`ca.IssuerServiceFile` with Go's `encoding/json.MarshalIndent`. Fields are:

| Field | Meaning |
| --- | --- |
| `registryDirectory` | Absolute directory of the existing local registry. |
| `registryConfiguration` | Exact `registry.Config` retained at initialization, including authority, domain, epoch and initial identity bindings. |
| `revision` | Exact approved `registry.Revision`, including `Number` and `Candidate`. Do not populate it by trusting an unverified database head. |
| `admissionWaitSeconds` | Positive maximum wait to acquire an operation's resources, in seconds. It does not limit the duration of signing. |
| `admissionCapacity` | Bound on admitted and queued operations together, from 1 through `registry.MaxPlanBindings`. There is no implicit default. |
| `sources` | One source for each distinct key reference needed by the non-retired issuers. |
| `tokenManagers` | Named PKCS#11 manager configurations, when used. Unused or duplicate managers are refused. |
| `administration` | Optional local grants for existing authenticated administrators. Omitted or empty grants enable no issuer administration rights. |
| `pendingRevision` | Optional exact prepared candidate for the administrative routes; requires nonempty local administration grants. Loading never activates or publishes it. |
| `otherRoles` | Complete inventory of DER SPKIs for other service roles, represented as JSON base64 strings. Use `[]` only for an explicitly empty inventory. |

Choose admission bounds for the deployment. They are resource controls, not
performance promises. The local registry uses the existing nosql-backed
bbolt or Badger implementation. Its store identity is verified before PKI
operations; choosing this startup mode does not add a new database backend.

For each source, `keyRef` is the lowercase hexadecimal reference recorded in
the approved issuer plan. Exactly one of `local`, `softkms` and `pkcs11`
must be present. The signing profile comes from the approved plan.

Local key source, shown as a template whose reference must be replaced:

```json
{
  "keyRef": "<approved 64-character lowercase hexadecimal key reference>",
  "local": {
    "reference": "/etc/bigfoot-ca/keys/issuer.pem",
    "passwordFile": "/etc/bigfoot-ca/secrets/issuer-password"
  }
}
```

For SoftKMS use the `softkms` field with the same two properties. Its reference
is an absolute filename for a single key or the existing canonical SoftKMS
composite reference. Local composite keys remain one encrypted PKCS#8 object;
SoftKMS composite components use the same manager. Modes are explicit and
are never substituted after a failure.

A PKCS#11 source has `manager`, `primary` and, for a composite key, `second`
inside `pkcs11`. Both components use the same named manager. The manager entry
has `name`, a public `uri`, and an optional `pinFile`. The URI must specify
an absolute `module-path`; supported public properties also include
`module-sha256`, `token`, `serial`, `slot-id`, `max-sessions` and
`sign-timeout`. Provider validation still applies. Inline PINs, `pin-source`,
query parameters and unsupported properties are refused. An omitted PIN file
selects the provider's no-login mode; it does not prompt or try another PIN.

Initialization and reopening use `ca.IssuerTokenInstance` on the exact same
public URI when constructing the token source. Changing that URI changes its
reference and requires an approved change, not an automatic remapping.
Software availability of an algorithm does not imply that a PKCS#11 provider
supports it.

## Local administration rights

Set `authority.enableAdmin` in `ca.json` and initialize the authority's
administrative database before enabling local `administration` grants. This
list does not create administrators or credentials. It assigns issuer-service
permissions to existing administrative identities and is loaded once at
startup. Stop the service before replacing the local policy.

Each grant contains the following identity fields, copied from the approved
registry and the existing administrative records, not inferred from names:

| Field | Binding |
| --- | --- |
| `authority` | Canonical UUID of this issuer registry. |
| `adminAuthority` | Authority identifier in the administrative record; its namespace is checked separately from the registry UUID. |
| `adminId` | Exact administrator record ID. One grant per administrator. |
| `loginProvisioner` | Stored ID of the administrator's authentication provisioner. |
| `targetProvisioner` | Exact provisioner ID required for key, impact, issuance-status, JWK-rotation and ACME-replacement permissions. |

Permission flags default to false. `read`, `validate` and `activate` control
revision operations. `restrict`, `retire` and `allowException` require
`activate` as well. `readImpact` and `readStatus` govern the impact inventory
of a key-compromise revocation and issuance status. Revoke through the normal
revocation API or `bigfoot ca revoke --reasonCode KeyCompromise`; recording that
revocation also blocks the subject key locally. There is no separate compromise
declaration permission, endpoint or command. `bigfoot ca admin issuer impacts
--issuance-id <uuid>` reads one page for the revoked issuance. The matching SDK
method is `GetKeyImpactsWithContext(ctx, issuanceID, cursor)`; the HTTP endpoint
is `GET /admin/key-impacts/{issuanceID}`, with only an optional `cursor` query.
A block does not implicitly revoke other certificates sharing the key.
`rotateJWK` and `updateACMEReplacement` govern their respective provisioner
operations. These flags do not bypass the server's administrator role checks;
global operations still require a super administrator. A grant does not load
or approve a candidate revision.

The list is bounded by `registry.MaxPlanBindings`. A disabled administrative
service with nonempty grants, foreign registry, duplicate administrator,
missing identity, missing required target or inconsistent activation flags
refuses startup. Credentials for an administrator absent from this list acquire
no issuer-service permission. Protect this file and its parent directories
against unauthorized modification; it is a local access policy, not a remote
API request.

### Persisted provisioner identities

Every provisioner declaration accepts an optional `id`. An explicit ID is a
public, opaque storage identity, not an authentication credential. It must be
nonempty, at most 256 UTF-8 bytes, have no leading or trailing whitespace or
control characters, and use the exact lowercase field name without duplicates.
An omitted ID keeps the adapter's derived identity. Saved declarations retain
an explicit ID so issuer bindings and administrative grants survive a
save/load cycle. The identity used to find and verify an incoming token is
unchanged.

When administration manages provisioners in the authority database, use their
stored IDs in the public declarations needed by the issuer plan, its bindings
and the local grants. Runtime authentication still uses the administrative
database. Editing a declaration does not create an administrative record or
grant a role. Duplicate storage identities, provisioner names and token lookup
identities are rejected in their respective namespaces.

## Initialize a registry with an existing key

`bigfoot ca issuer init` creates a new local registry for one explicitly
selected key. It generates neither the private key nor a CA certificate.
Prepare the key with the existing key tools or provider workflow, and export
its public SPKI as a single `PUBLIC KEY` PEM block. For composite keys, use
the indivisible encrypted local object or the explicit SoftKMS/provider
workflow described in [Composite signing CAs](composite-signing-ca.md).
A local composite object cannot be reused as a SoftKMS object by changing its
reference: these two modes deliberately use different protection domains.

For example, retain this local manifest with operator-controlled absolute paths:

```json
{
  "engine": "bbolt",
  "subject": {
    "CommonName": "Example issuing CA",
    "Organization": ["Example"]
  },
  "publicKeyFile": "/etc/bigfoot-ca/issuer-public.pem",
  "source": {
    "local": {
      "reference": "/etc/bigfoot-ca/issuer-key.pem",
      "passwordFile": "/etc/bigfoot-ca/issuer-password"
    }
  },
  "otherRoles": []
}
```

`engine` is explicitly `bbolt`, `badgerv1` or `badgerv2`; these are registry
formats, independent of the authority database configuration. `subject` uses
the standard Go `pkix.Name` fields (`CommonName`, `SerialNumber`, `Country`,
`Organization`, `OrganizationalUnit`, `Locality`, `Province`, `StreetAddress`
and `PostalCode`). Custom `Names` and `ExtraNames` are refused. The signing
profile is derived from the exact public SPKI, then checked against the key.

The source uses the same `local`, `softkms` or `pkcs11` definitions as the
runtime file. Initialization accepts one token manager, used by both components
of a composite key. `source.keyRef` may be omitted at initialization; if
provided, it must match. The result supplies its canonical value for later
runtime configuration. `otherRoles` is required and contains DER SPKIs encoded
as base64 JSON strings for all other managed roles. `[]` explicitly declares
no other roles. Shared material, including a reused composite component, is
refused. The inventory remains operator-supplied and cannot discover unknown
third-party keys.

```sh
bigfoot ca issuer init /etc/bigfoot-ca/initialization.json \
  --offline --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/pinned-registry.json --json
```

The output configuration file must be new and outside the registry directory;
an existing file is never overwritten. Its parent must already exist and be
under operator control. The command reserves this file before initializing,
writes the canonical public registry configuration and synchronizes it before
printing the result. On Unix it also synchronizes the directory reservation;
Windows uses the file flush. These steps do not replace a verified backup or
guarantee storage hardware behavior.

The JSON result contains `authority`, `generation`, `keyRef`, `sha256` (CSR
DER hash) and `csr` (PEM). Text output contains the same public references and
CSR. Generation equals the initialization attempt UUID. Retain the configuration
independently: later commands compare it against the site instead of adopting
the site's contents as trusted input. Send the CSR to the offline parent;
after receiving its chain, use the trust and import commands below. Policy,
CRL preparation and activation remain separate authorized operations.

Malformed manifests, unknown/duplicate fields, invalid role inventories,
ambiguous provider selections and existing sites fail. The manifest is bounded
by `config.MaxConfigurationFileSize`, the public key by
`composite.MaxTransportPEMObjectBytes`, and roles by `registry.MaxPlanBindings`.
No source is substituted. The initialization intent precedes signing, and
the exact CSR is retained in the completed registry. A second invocation cannot
generate a replacement request at that site. An error retains durable site
evidence; it does not authorize deleting the site and retrying an uncertain
signing call. An unused empty output reservation is removed; a partially
written configuration is retained for inspection. A later standard-output error
does not erase the completed registry or its independent configuration: use
`initial-csr` to read the saved request.

`--timeout` defaults to 300 seconds and is checked between stages. A synchronous
provider call must return before its resources can safely be closed. A timeout
does not establish that the provider had no effect. SDK users call
`ca.InitializeIssuerRegistry(ctx, directory, manifestPath)` and retain its
public `Configuration`, `Generation` and exact CSR DER. The function closes its
store and managers; an uncertain signer retirement reports an error and retains
provider resources instead of closing them beneath that handle.

## Local anchor approval and chain import

Stop every writer before using `bigfoot ca issuer`. These commands use an
existing registry and the canonical public configuration independently retained
by its operator. Keep the directory and its ancestors under operator control.
The `--offline` flag confirms these conditions; it does not stop running services.
Filesystem permissions and the registry owner lock govern local access. There is
no remote route that can approve an anchor or supply arbitrary filesystem paths.

Authenticate the SHA-256 fingerprint of the root certificate DER independently
before approving it. Supply a single PEM certificate:

```sh
bigfoot ca issuer trust root.pem --fingerprint "$ROOT_SHA256" \
  --offline --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/pinned-registry.json --json
```

Archive a chain using the generation UUID and signer reference from its local
enrollment. The PEM file is ordered **root first, issuing CA last**, including
the already approved root. A root that is itself the issuer uses a single
certificate. A supplied chain cannot approve its own root:

```sh
bigfoot ca issuer import issuer-chain.pem --generation "$GENERATION" \
  --key-ref "$SIGNER_REFERENCE" --anchor "$ROOT_SHA256" \
  --offline --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/pinned-registry.json --json
```

References are nonzero lowercase 64-character SHA-256 values; generation UUIDs
must use their canonical form. The registry verifies the chain, validity at the
current time, key binding, enrollment and role separation. The command accepts
at most 32 CA certificates, bounded by `composite.MaxTransportPEMBundleBytes`
and the transport DER limit. Certificate PEM blocks with headers, unrelated
text, private-key blocks, malformed inputs and special files are refused.
The pinned configuration input is bounded to 2 MiB, then validated against the
registry's stricter canonical record limit. Final symbolic links are refused.

Both commands return the authority and anchor references. Import additionally
returns the generation, exact certificate version and chain reference. Their
JSON keys are `authority`, `anchor`, `generation`, `version` and `chain`, with
the last three present only for import. Archiving does not activate an issuer
or select active trust. Activation remains a separately authorized operation.
Missing anchors, foreign configurations, invalid chains and conflicting
generation/key bindings fail. An output error after a committed archive does
not roll back the archive; retaining or reading the same public result does not
invoke a signer.

To recover the exact initial CSR for delivery to an offline parent, use
`bigfoot ca issuer initial-csr` with the same `--offline`, `--registry-dir` and
`--registry-config` flags. Standard output contains PEM; `--json` returns
`authority`, `attempt`, `sha256` and `csr` (PEM text). The command requires no
private key and never generates a replacement CSR. SDK users call the existing
`registry.Store.PinAnchor`, `RegisterPath` and `InitialCSR` services and close
their store after use. These commands do not create the registry or an enrollment.

## Enrolling another issuer or requesting recertification

`bigfoot ca issuer enroll` signs a new CSR with an existing key in an already
initialized registry. Choose and retain a request UUID and generation UUID before
calling it. A new generation uses a new key and DN; reuse is governed by the
separate continuity controls, which this command cannot bypass. To request
recertification of the same generation and key, use a new request ID only after
the preceding request's certificate response has been imported successfully.

The local enrollment manifest contains:

```json
{
  "id": "<canonical-request-UUID>",
  "generation": "<canonical-generation-UUID>",
  "subject": {"CommonName": "New issuing CA"},
  "publicKeyFile": "/etc/bigfoot-ca/next-issuer-public.pem",
  "source": {
    "local": {
      "reference": "/etc/bigfoot-ca/next-issuer-key.pem",
      "passwordFile": "/etc/bigfoot-ca/next-issuer-password"
    }
  },
  "otherRoles": []
}
```

Replace the UUID placeholders with canonical nonzero values. The public key,
subject fields, optional source `keyRef`, explicit SoftKMS or PKCS#11 selection,
`tokenManagers` and complete `otherRoles` inventory have the same contracts as
initialization. There is no `engine` field: the store is already selected by its
independently retained configuration. The command does not generate any key.

```sh
bigfoot ca issuer enroll /etc/bigfoot-ca/enrollment.json \
  --offline --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/pinned-registry.json --json
bigfoot ca issuer csr "$REQUEST_ID" \
  --offline --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/pinned-registry.json
```

Both commands emit CSR PEM by default. Their JSON output contains `authority`,
`id`, `generation`, `keyRef`, `sha256` and `csr` (PEM text). `keyRef` and `sha256`
are lowercase hexadecimal digests; retain these public references with the
request. Use the returned generation and signer reference when importing the
parent's response. Neither enrollment nor reading activates the issuer.

The registry binds the exact subject, SPKI, generation and signer reference
before invoking the signer. An ID already completed when inspected is refused
by `enroll`; a concurrent exact call may return the same durable result, never
a second signature. An uncertain attempt remains refused even after its
credentials are repaired. Choosing another request ID cannot bypass an
unresolved request for the same generation. Inspect and retain the evidence;
do not delete the registry or make a replacement attempt to evade uncertainty.

`csr` is a read-only lookup, with no key, password, PIN or provider access. It
returns the original verified bytes after restart or loss of command output.
Missing, uncertain and malformed records are distinct errors; a missing record
is not proof that an external effect could not have occurred. The observation
does not reserve a generation, mark a request complete or repair anything.
Registry ownership and filesystem permissions protect this local lookup; it is
not a remote route accepting arbitrary enrollment IDs or file paths.

`enroll --timeout` defaults to 300 s and checks cancellation between stages.
A synchronous provider call must return before cleanup; timeout or output
failure does not prove that no CSR was stored. No automatic signing retry occurs.
Signer errors preserve both the safe provider classification and any durable
uncertainty. An uncertain signer close retains its provider resources.

SDK callers use `ca.CreateIssuerCSR(ctx, store, manifestPath)` and
`registry.Store.EnrollmentCSR(requestID)`. The caller owns and closes `store`.
The creation result contains only public references and DER CSR bytes. A cleanup
error can accompany a completed result. Observation returns the public
`registry.Enrollment` and exact CSR; `ErrUncertain` returns the public request
with no CSR, while `ErrMissing` returns no request. Returned buffers belong to
the caller and cannot mutate durable evidence. No schema migration is needed.

## Preparing and activating the first revision

After importing a subordinate CA, record its parent's signed CRL. Only the
public CRL is needed; the parent signing key stays offline. Use the exact
generation, certificate version and chain references returned by `issuer import`:

```sh
bigfoot ca issuer parent-status parent.crl --generation "$GENERATION" \
  --version "$VERSION" --chain "$CHAIN" --max-age-seconds 0 \
  --offline --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/pinned-registry.json --json
```

The input is DER or one `X509 CRL` PEM block. The registry verifies its signature,
parent binding, validity and monotonic status. `--max-age-seconds` is required:
zero selects recorded-status mode; a positive value requires fresh evidence.
It must match the selected issuer's `parentStatus` policy in `ca.json`. The
JSON result is `registry.ParentEvidence`, including the exact version, parent
key, serial, CRL fingerprint and number, observation times and revocation state.
An invalid replacement leaves the previous signed observation intact. The SDK
equivalents are `registry.Store.RecordParent` and `ParentStatus`.

Register the issuing CA's own CRL population separately with
`bigfoot ca issuer crl-scope scope.json`, using the same three offline/store
flags. `scope.json` is the canonical JSON encoding of `registry.CRLScope`:
`Owner` is the imported `registry.Path` (`Generation`, `Version`, `Chain`),
`IDP` is the exact distribution URL, and `Aliases` is null or a sorted array
of historical URLs. Digest fields in typed registry JSON are arrays of 32 byte
values, unlike hexadecimal command flags and command results. Encode the typed
object in field order; indentation is permitted. Unknown/duplicate fields and
noncanonical encodings are refused. The operation registers but does not fetch
or publish the URL. `--json` returns `scope`, the lowercase hexadecimal digest
to put in the issuer selection and publication policy. SDK users call
`registry.Store.RegisterCRLScope`.

Create an operator-controlled bootstrap manifest with these three fields:

| Field | Required value |
| --- | --- |
| `service` | The `IssuerServiceFile` described above, with the independently retained initial `revision` (number from initialization, zero candidate), exact registry configuration, sources, other-role inventory and admission limits. |
| `approval` | A nonzero 32-byte digest identifying the operator's approval record. It is an attribution reference, not a credential or an automatically generated approval. |
| `policies` | The complete typed `authority.IssuerPolicies`: `Publication`, `Revocation`, `Certificates`, and `LifetimeSeconds`. Each allowed operation needs an explicit policy row; no grant is inferred. |

Each publication row binds the registered scope to its exact generation and
signing profile. Certificate and revocation rows additionally bind the protocol,
provisioner and subject population. Use the same approved policy semantics as
the runtime; merely including an issuer in `ca.json` grants no operation.
The bootstrap manifest uses the typed SDK JSON encoding; secret values are
excluded, while protected secret-file paths remain in `service.sources`.

Run each step explicitly, with all writers stopped:

```sh
bigfoot ca issuer prepare-first /etc/bigfoot-ca/bootstrap.json \
  --offline --ca-config /etc/bigfoot-ca/ca.json --json
# Retain the returned candidate digest as CANDIDATE.
bigfoot ca issuer publish-first-crl /etc/bigfoot-ca/bootstrap.json \
  --offline --ca-config /etc/bigfoot-ca/ca.json \
  --candidate "$CANDIDATE" --scope "$CRL_SCOPE" --json
# Repeat publication only for each different required scope.
bigfoot ca issuer activate-first /etc/bigfoot-ca/bootstrap.json \
  --offline --ca-config /etc/bigfoot-ca/ca.json \
  --candidate "$CANDIDATE" --json
```

Preparation checks the archived paths and signer ownership, then stores an
inactive proposal. Publication checks the complete policy set and configured
local listener ownership, signs the named first CRL and verifies its local
durable readback. It does not start a listener or contact an external URL.
Activation rechecks the exact candidate, policy, key possession, role separation
and required CRL evidence before switching the durable revision. Missing CRLs
are an error, never an instruction to sign them automatically.

`prepare-first` and `publish-first-crl` return `candidate` in JSON.
`activate-first --json` returns the complete `IssuerServiceFile`; retain this
output independently as the runtime file before starting the server. The text
form reports the revision and candidate only. All commands default to a 300 s
supervision deadline checked between stages; a synchronous provider call may
finish after that deadline. This is not a signing latency promise.

These commands refuse a registry that already has an active revision. Use the
next-revision workflow below for later changes; the first
activation adapter does not hot-reload a running service. A scope with any prior
CRL reservation is refused by `publish-first-crl`, including a completed one.
Output or cleanup failure can follow a durable effect. Inspect the existing
public registry inventory and results instead of replaying the operation. After
lost activation output, verify the head against the independently retained
candidate and expected successor number before retaining a runtime document;
never adopt an arbitrary current revision from the registry.

SDK callers use `ca.PrepareInitialIssuerRevision`,
`ca.PublishInitialIssuerCRL` and `ca.ActivateInitialIssuerRevision`. Each call
opens and closes its own store, catalog and provider managers. A non-nil
activation result with an error means the revision committed but cleanup failed.
An uncertain signer retirement keeps its resources intact and reports failure.
These local adapters do not generate keys, approve roots, repair incomplete
operations or provide an administrative HTTP route to local files.

## Preparing a later revision

Use the existing enrollment, trust, chain-import and parent-status operations
to register the proposed issuers before preparing their selection. New trust
anchors require the same independent approval as the first issuer. Register a
new CRL scope for each new issuer population; an existing scope's binding is
immutable. Keep the previous issuers and CRL scopes needed to validate and
revoke existing certificates in the approved selection.

Stop the service and all other writers for the local preparation and publication
steps. Retain the current `ca.json` and runtime document independently. The
runtime document supplied to these commands must not have `pendingRevision`.
Prepare a separate `next-ca.json`: only `root`, `issuers` and `issuerBindings`
may differ. Listener identity, database, provisioner authentication and other
service settings are checked for equality. Changing these settings is a
separate configuration operation, not part of a revision activation.

The next-revision manifest uses the same `ca.IssuerBootstrapFile` format as
above, with these differences:

- `service.revision` pins the exact **current active** revision, not its successor.
- Registry configuration, directory and admission bounds match the current
  runtime document. `service.sources`, `service.tokenManagers` and
  `service.otherRoles` cover the complete proposed selection.
- Omit `service.administration` and `service.pendingRevision` in this manifest;
  it cannot introduce access rights or recursively load another candidate.
- `approval` identifies the independently approved change. `policies` contains
  the complete proposed policy set. `LifetimeSeconds` must match the active
  service lifetime; it cannot silently change the running service's bound.

```sh
bigfoot ca issuer prepare-next /etc/bigfoot-ca/next-revision.json \
  --offline --active-config /etc/bigfoot-ca/ca.json \
  --issuer-runtime /etc/bigfoot-ca/issuer-runtime.json \
  --ca-config /etc/bigfoot-ca/next-ca.json --json
```

Retain the returned `candidate` digest. Preparation stores an inactive proposal
and opens the proposed keys to verify possession and separation. It does not
activate, publish a CRL, start a listener or contact a remote service.

For each **new, never-reserved** scope requiring publication:

```sh
bigfoot ca issuer publish-next-crl /etc/bigfoot-ca/next-revision.json \
  --offline --active-config /etc/bigfoot-ca/ca.json \
  --issuer-runtime /etc/bigfoot-ca/issuer-runtime.json \
  --ca-config /etc/bigfoot-ca/next-ca.json \
  --candidate "$CANDIDATE" --scope "$NEW_SCOPE" --json
```

Use the existing scope returned by `crl-scope`. Publication validates the exact
proposal, local distribution binding and policy. It does not activate the
revision. A previously reserved scope is refused even if its publication
completed; an error or lost output requires observation of durable state, not
an automatic repeated signature. The commands default to a 300 s supervision
deadline and do not interrupt a synchronous provider call.

### Loading and activating the prepared candidate

Add `pendingRevision` to the **current** runtime document. This template uses
absolute operator-controlled files and a lowercase SHA-256 string copied from
`prepare-next`:

```json
{
  "pendingRevision": {
    "configuration": "/etc/bigfoot-ca/next-ca.json",
    "manifest": "/etc/bigfoot-ca/next-revision.json",
    "candidate": "<64 lowercase hexadecimal characters from prepare-next>"
  }
}
```

This is an additional field, not a replacement for the rest of the runtime
document. Keep its existing current revision, sources and local administration
grants. Start the server with the current `ca.json` and this runtime file.
Startup verifies the candidate against the stored proposal and exact base,
loads its independent signer catalog and makes it available to administration.
It does not activate it, publish missing CRLs or alter the current selection.
Missing files, changed approval, changed policies, stale base, changed service
settings or unavailable keys refuse startup.

The existing authenticated commands validate and activate that exact candidate:

```sh
bigfoot ca admin issuer validate \
  --authority "$AUTHORITY" --epoch "$EPOCH" \
  --expected-revision "$CURRENT_REVISION" --candidate "$CANDIDATE" \
  --ca-url "$CA_URL" --root /etc/bigfoot-ca/service-root.pem \
  --admin-cert /operator/admin.crt --admin-key /operator/admin.key \
  --admin-password-file /operator/admin-password
```

After inspecting validation, use the same explicit parameters with
`bigfoot ca admin issuer activate`. The server requires the existing
administrator role and the distinct local grants for validation, activation,
restriction, retirement or exceptions as applicable. Validation does not
activate. Each command makes one target request; after an unknown mutation
outcome, read `bigfoot ca admin issuer current` instead of replaying activation.
The HTTP routes are `POST /admin/issuer-revisions/validate` and
`POST /admin/issuer-revisions/activate`; SDK callers use the corresponding
`AdminClient` methods with a context.

After confirmed activation, retain the returned exact revision and candidate
independently. Prepare the next cold-start documents explicitly: use the approved
`next-ca.json`, update the runtime revision and its sources, managers and role
inventory from the approved manifest, preserve the local administration grants,
and remove `pendingRevision`. The running service does not rewrite configuration
files. An old runtime pin refuses restart rather than adopting an unexpected
database head. Shutting down before activation closes the pending catalog and
leaves the current revision unchanged.

Local SDK callers use `ca.PrepareNextIssuerRevision` and
`ca.PublishNextIssuerCRL` with the current and proposed configurations, current
runtime filename and preparation manifest. Both own and close the resources
they open. Preparation and publication remain local operations; no new HTTP
route accepts key references, configuration files or an arbitrary candidate.

## Files, errors and shutdown

Keep the runtime file, secret files and their parent directories under the
operating identity's control. References must use clean absolute paths;
UNC paths, final symbolic links and special files are refused by the runtime
file reader. Configuration size is bounded by `config.MaxConfigurationFileSize`;
password and PIN files are bounded to 4096 bytes. Trailing whitespace is
removed from secrets, following the command's password-file convention.
Empty secrets are refused. Do not put private keys or passwords in the runtime
JSON, logs or command arguments.

Malformed or duplicate JSON fields, missing inventories, stale revisions,
foreign store identities, unavailable credentials and mismatched keys refuse
startup. The loader does not infer that an interrupted operation had no effect.
After changing an issuer revision through an authorized workflow, retain its
new exact revision and matching selection for the next cold start.

The command drains the CA before closing its catalog, provider managers and
registry. An incomplete shutdown reports an error and retains resources rather
than closing them beneath an active operation. Embedded callers use
`ca.LoadIssuerService`, pass `owned.Service()` to `ca.WithIssuerService`, and
call `owned.Close()` only after the attached CA has stopped. Failed loads close
resources they can safely retire; an uncertain signer retirement is reported
explicitly.

## Revoking and inspecting a local CA key

Stop every registry writer and use operator-controlled directories and pinned
configuration. Filesystem permissions authorize this offline interface; a remote
administrator's subject-key permission does not grant local CA-key authority.
Use the existing revocation command with the `CACompromise` reason:

```sh
bigfoot ca keys inspect-ca issuer.pem --offline \
  --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/registry.json --json
bigfoot ca revoke --local-ca-key issuer.pem --reasonCode CACompromise --offline \
  --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/registry.json \
  --operation-id OPERATION_UUID --actor-digest ACTOR_SHA256 \
  --proof-digest MANDATE_SHA256 --json
bigfoot ca keys ca-revocation OPERATION_UUID --offline \
  --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/registry.json --json
```

The UUID must be canonical and nonzero. Actor and mandate digests are nonzero
SHA-256 fingerprints of the authorized operator and protected supporting record;
never pass their secret contents. The command requires exactly one PEM CA
certificate whose complete canonical public key is registered as a CA in this
store. A subject key, unknown key, composite component or unregistered
recombination is refused. The certificate supplies the public key, not a new
trust assertion: it does not approve an anchor or establish chain validity.

The revocation durably blocks use of the registered CA key and records the
operation. By default, it marks the whole key as compromised. The optional
`--compromised-component` selects an exact canonical component fingerprint;
the enclosing key is still blocked. It does not revoke the CA certificate at
its parent, add that certificate to a CRL, or revoke every previously issued
certificate. Request any required parent revocation through that parent's
normal authorized revocation interface. Existing certificates and proofs remain
readable. No signer, private key, network call or separate incident workflow is
used for this local block. Remote credential options are incompatible.

`inspect-ca` reports authority, epoch, revision, canonical key and component
fingerprints, key status version and whether the key is blocked. These identify
canonical keys, not certificate DER or raw SPKI hashes. This snapshot grants no
reservation for a later mutation. `ca-revocation` reads an existing local CA-key
revocation by its UUID. It reports the authority, source, epoch, revision, key,
optional component, prior key version, record version and UTC time, excluding
protected actor and mandate attribution. It cannot read a subject-key record.

Plain text is the default; `--json` returns one JSON object. File, reference,
store and output failures return an error. An output failure after recording
does not undo the block. After a lost response, read the original operation;
do not repeat it. An absent record remains an unknown observation, not proof
that an effect did not occur. Protect saved reports under the operator's
retention policy.

The local Go SDK uses `Store.RecordRevocation` with a `CAKeyRevocation` target,
reason 2, exact authority/epoch/revision/key version and a whole-second UTC time.
It validates role, component and state atomically. `Guard.Revoke` accepts only
issued-certificate targets and cannot acquire this local CA-key power.
`Store.CAKeyStatus` and `Store.Compromise` with `LocalCACompromise` provide the
preflight and durable read. The caller owns and closes the store; the latter
read includes protected attribution and must be authorized and filtered before
external disclosure. Neither read authorizes a mutation.

## Maintaining CRLs while the registry is stopped

`bigfoot ca issuer refresh-crls` and the local SDK `ca.RefreshIssuerCRLs` maintain
the exact committed revision pinned in an issuer runtime manifest. Stop all
writers and protect both configuration files, signer files and their ancestors.
This local operation is not an HTTP endpoint and does not start a listener.

```sh
bigfoot ca issuer refresh-crls /etc/bigfoot-ca/issuer-runtime.json --offline \
  --ca-config /etc/bigfoot-ca/ca.json --timeout 300s --json
```

The command checks the independent registry identity, revision, issuer selection,
stored policies, signer possession and local CRL distribution binding used at
startup. It uses the selected provider without fallback. An unavailable signer,
busy registry, mismatched configuration or invalid policy fails the operation.
It does not stage a pending revision, enable administration or activate traffic.

Current complete CRLs are unchanged. A due list is signed and published under
its existing policy. If exact signed DER is already durable but its readback was
interrupted, only that DER is verified and confirmed; no second signature or
number is produced. A signing result that was not retained remains unknown and
its number stays consumed. When the service guard starts under exclusive local
ownership, it clears incomplete publication reservations without signing or
replaying them. This command can then publish a new list at a higher number.
Ordinary store inspection does not perform this cleanup. Normal server startup
still requires the configured publication evidence and freshness; it never
signs a replacement implicitly.
Independent operations are not blocked solely by a lost provider response;
their own authorization, key status and publication requirements still apply.

The positive timeout defaults to 300 seconds. It bounds context-aware steps;
synchronous provider calls may finish later. JSON output contains the confirmed
`revision` number and lowercase SHA-256 `candidate`; text output identifies the
same revision. The SDK returns that revision only after resource cleanup succeeds.
An error, cancellation or output failure can follow a durable publication of one
or more lists. Inspect the existing state; an error is not evidence of no effect.
No private key or credential is included in the result.

## Backing up a stopped local registry

The local SDK `registry.FreezeBackup` and `bigfoot ca issuer backup` export the
same frozen inventory and archive. There is no HTTP backup endpoint. Stop every
writer, including auxiliary ACME writers, before calling either interface.
Control the source, destination and their ancestors throughout the operation;
the local registry lock does not stop an unrelated auxiliary writer.

Supply the independently retained registry configuration. Both directory paths
must be absolute, normalized and free of symbolic links. The archive directory
must not exist, and must be outside the source. The operation takes exclusive
local registry ownership, checks its identity, and refuses a busy or mismatched
store. Supported local stores are bbolt, Badger v1 and Badger v2, through the
existing nosql boundary. This command does not export a shared remote store.

For example, set bounds appropriate to the stopped site's measured contents:

```sh
bigfoot ca issuer backup /srv/protected-backups/registry-snapshot --offline \
  --registry-dir /var/lib/bigfoot-ca/registry \
  --registry-config /etc/bigfoot-ca/registry.json \
  --max-rows 2000 --max-files 64 --max-bytes 33554432 \
  --max-scopes 10 --max-open 32 --timeout 300s --json
```

All five positive bounds are mandatory. The example values are input bounds,
not capacity recommendations: `max-rows` limits registry rows; `max-files`
limits auxiliary store files; `max-bytes` limits each registry or auxiliary
snapshot stream in bytes; `max-scopes` limits CRL scope entries; and `max-open`
limits unfinished operation records included in the inventory. Exceeding any
bound fails instead of returning a partial success. The positive timeout
defaults to 300 seconds and is checked between snapshot steps. It does not
interrupt a synchronous storage call or promise completion within that period.

JSON output contains `inventory` and its lowercase SHA-256 `sha256`. Text output
contains the authority, epoch, seal and row count. The archive's `frozen.json`
retains the exact public inventory. Keep the inventory and seal independently
protected so a later archive alteration cannot replace its reference. The seal
is an integrity reference, not a signature or an independent authenticity proof.

The archive contains registry and auxiliary records, which may include protected
data, and is created with private local permissions. Protect it at rest and in
transit under the operator's policy. It has no startup marker and cannot be used
as a running registry. It does not back up external signer keys, service
configuration, the RA witness or other separately operated stores. This is not
a claim of a complete deployment backup or of successful restoration.

An incomplete archive created by the call is removed after an error; an existing
destination is never overwritten or removed. Once completed, the archive is
retained even if writing the terminal output fails. Inspect its retained
inventory instead of treating the error as proof that no archive exists.
Cleanup failures are errors too. Neither interface signs, restores, generates
keys, changes the active issuer or replays an operation. The SDK caller supplies
a context and `registry.RecoveryLimits`; the function owns and releases the
temporary store handles it opens.

## Restoring a stopped local registry

Use `registry.RestoreBackup` or `bigfoot ca issuer restore` for a single offline
installation into a new private directory. There is no HTTP restoration route.
Stop all writers, preserve the original and restore the complete set of
participating stores from the same coherent freeze. Restore external keys and
other separately operated stores under their own procedures before startup.
The archive cannot establish that no later issuance, revocation or publication
occurred. If that condition or the consistency of the set is unknown, keep the
copy stopped; this command cannot reconstruct the missing facts.

```sh
bigfoot ca issuer restore /srv/protected-backups/registry-snapshot --offline \
  --registry-dir /var/lib/bigfoot-ca/restored-registry \
  --registry-config /etc/bigfoot-ca/registry.json \
  --inventory /srv/protected-backups/registry-snapshot/frozen.json \
  --seal "$INDEPENDENTLY_RETAINED_LATEST_SEAL" \
  --max-rows 2000 --max-files 64 --max-bytes 33554432 \
  --max-scopes 10 --max-open 32 --timeout 300s --json
```

The same five bounds and path requirements as backup apply. The destination
must not exist. `--inventory` accepts the canonical public inventory; `--seal`
must be the independently protected seal of the latest coherent freeze, not a
value derived from an untrusted archive. It is an integrity reference, not proof
of freshness. A different pinned configuration, seal or archive is refused.

The restored identity, serials, CRL counters, published bytes, revocations,
key blocks and known results are retained. Reserved operations proven never
dispatched become rejected without releasing their identifiers; uncertain
effects remain uncertain. Restoration invokes no signer, makes no network call,
replays no operation and does not republish CRLs. Expired CRLs remain historical
evidence and cannot be served as fresh lists. A restored incomplete CRL
reservation is cleared when the service guard takes ownership, with its number
still consumed. Read-only inspection leaves it unchanged.

There is no multi-step restoration or resume command. A returned failure cleans
up the new incomplete copy where filesystem access permits and reports cleanup
errors. An abrupt process stop or an obstructed filesystem may leave an unusable
partial target; remove only that failed output under operator control before a
new installation. An existing target is always refused. Completed installations
are preserved if later cleanup or output fails. The SDK returns a nonzero
`registry.Config` when installation completed; JSON output contains that same
configuration. Inspect the target against the pinned configuration instead of
inferring from an output error that nothing was installed.

An interrupted issuance with no durable result remains uncertain under its
consumed operation identifier. Bigfoot does not offer an operator command to
replay it, inject a result, or declare a provider's missing response a refusal.
Read-only operation observation retains any result already stored. Independent
operations remain subject to their own authorization and key state. Actual MTC
checkpoint handling follows its separate protocol; this rule adds no append
adapter to the X.509 registry.

If result-storage admission times out before signed bytes become durable, the
publication outcome remains uncertain and its number remains consumed. The
bounded queue does not permit a retry of that operation.

## Operation-specific exceptions and revocation inspection

A resolved certificate policy can carry `Exceptions`, a list of at most three
approved grants, one each for `issue`, `renew` and `rekey`. Each entry carries
its exact `Scope`, `Operation`, `Approved`, `Owner`, `Reason`, `RiskReference`,
`ReviewAt` and optional `EndsAt`. An exception applies only to its operation;
missing grants, explicit denials and blocked keys remain refusals. Duplicate
operations and combining `Exceptions` with the historical `Exception` field
are rejected. Historical single-exception documents remain readable without
rewriting their fingerprints.

Review dates are advisory. An end date is exclusive and checked at the point
of use. Within `Exceptions`, an expired grant remains visible but cannot
permit its operation; it does not terminate other grants. CRL publication
requires its own policy, independently of certificate-signing exceptions.

Issuer revision `current` and `validate` responses expose `revocation` rows
with their exact policy and separate `Self` and `Token` modes. These fields
are preserved by the HTTP API, Go SDK and JSON CLI output. Exception owner,
reason and risk-reference text remain excluded from these public projections.

Conversion plans with a CRL distribution point require an explicit `Bound`
for the first path of each issuer generation. It is the greatest consumed
number, including reservations that never produced a published CRL. Supply
`"0"` only with independent evidence that no number was consumed. The absence
of a stored CRL is insufficient evidence. Missing, malformed or insufficient
bounds are refused before creating the target and identify the issuer and
field in the diagnostic.


## Per-certificate routing

The stable ID of the default group is derived from the logical authority UUID.
Key rotation, renaming another group, and a different authority using the same
DN cannot transfer that identity. Only an administrator can create a named
group. See [administrative grants, actions and examples](population-administration.md)
and [tested transition scenarios](population-scenarios.md).

Use an authorized group name when preparing a native JWK token and when
submitting its exact CSR. An omitted choice uses the protected default.
Native successors inherit the predecessor's current group. The signed
holder proof, old certificate receipt and original authorization stay in
force. A policy chooses only an available generation allowed for that
operation. Renewal preserves the SPKI. Rekey requires a new, independently
authorized key. No operation falls back to a different group on refusal.

Windows are evaluated per operation in UTC with an inclusive start and
exclusive end. A deadline caps the actual DER validity, independently of
the last instant at which the operation can start. The shorter of the
request, issuer, authorization, policy and applicable exception limits wins.
A restriction on a subject algorithm is distinct from one on its issuer or
the signature on a CRL. Revocation recording remains available when a new
CRL signature cannot be authorized. Inspect the publication separately.

## Authenticated populations within a provisioner

An issuer binding may specify `population` and `principals` in the configuration
file. `population` is an operator-managed policy name, not a request parameter.
Omitting it retains the historical `all` scope and encoding. `principals` is a
list of lowercase, 64-character hexadecimal SHA-256 principal identifiers.
The SDK uses the same fields as `registry.IssuerBinding.Population` and
`Principals` (32-byte digests).

A binding without principals is the provisioner's fallback. At most one such
binding is allowed per protocol and provisioner. An authenticated principal
listed in a named binding uses that binding exclusively: a refused named policy
never falls back to the default policy. Duplicate population names, duplicate
principals across bindings, ambiguous defaults and oversized lists are refused.
Set `maxPopulationPrincipals` at the top level of `ca.json` alongside
`issuerBindings`. Omission uses 4,096. An explicit value must be an integer
from 1 through 2,147,483,647. The limit applies to each list separately.
Reducing it preserves existing records and prevents approval of a proposed
over-limit list. Resolve the reported overage without truncating historical
lists. A certificate group can contain more leaves than this limit.

An individual registry value is limited to 2 MiB. Large logical proposals,
policy documents and movement manifests use immutable ordered pages. The
registry verifies lengths, counts, ordering and digests before publishing
the reference. Readers reject incomplete content. Plan for available memory,
transaction budgets, storage and independent request and file limits. See
[registry storage and recovery](local-authority-store.md#certificate-group-records).

The identity is derived only after the provisioner has authenticated the
credential. Native JWK uses the verified token subject; OIDC and K8sSA use the
verified issuer and subject; X5C uses the verified credential certificate's
SPKI. ACME uses its authenticated account ID. No identity is derived from the
requested certificate's algorithm or from an untrusted population claim.
Provisioner IDs are the stable configured IDs, not their display names.

For an operator preparing JWK membership, the digest is SHA-256 of
`bigfoot/native/principal` followed by a zero byte and the compact Go JSON
encoding of `[provisionerID, verifiedSubject]`. For ACME it is SHA-256 of the
account ID's UTF-8 bytes. OIDC and K8sSA use the prefix
`bigfoot/native/jwt-principal`, a zero byte, then compact Go JSON
`[provisionerType, provisionerID, verifiedIssuer, verifiedSubject]`, where the
provisioner type is the numeric SDK value (OIDC: 2; K8sSA: 8). X5C uses
`bigfoot/native/x5c-principal`, a zero byte, then compact Go JSON
`[provisionerID, spkiDigest]`; `spkiDigest` is the SHA-256 of the verified
credential's DER SPKI encoded as an array of 32 byte values, not base64.
Retain the exact authenticated identifiers; a digest
is a selector, not authentication evidence. The SDK's `ResolveBinding` resolves
an already authenticated identity and does not authenticate it on behalf of its
caller. Account creation and membership approval must precede requests that
require a restricted binding.

JWK retains its explicitly authorized issuer selector. X5C, OIDC, K8sSA and
ACME use fixed bindings and reject client issuer selection. K8sSA credentials
may authorize new CSRs while each exact request remains independently consumed.
SCEP's shared challenge does not distinguish clients: only a whole-provisioner
fallback is supported. The RA adapter likewise has a whole-provisioner fixed
binding. Unsupported adapter/binding combinations are rejected during plan
preparation. The dedicated SLH proof route remains separate from ordinary JWT
issuance.

An assignment retains its effective population with its original policy and
revision. Renew/rekey and historical revocation use that retained scope and
recheck current rights. Changing the current issuance binding does not transfer
rights over an old leaf. An ACME order keeps its original fixed assignment;
finalization also checks current authorization. Older assignments without the
population field still denote `all` and are not rewritten.

A managed ACME order without `replaces` selects the default certificate group.
For `replaces`, the CA uses the exact predecessor verified for the same
account and provisioner. A new order follows that certificate's current group
after an administrative move. The order pins the group revision and the
account's fixed issuer. Changing the group revision before signing prevents
finalization of that order. Clients cannot select or redirect a group.

At finalization, the CA classifies the replacement using the verified request,
predecessor and target issuer. Renewals and rekeys use the current group's
lifecycle rules. A replacement classified as fresh issuance, including a
change of issuer generation, requires both admission to that group and
`issue` permission. An order alone confers neither permission.

## Revocation coverage during policy changes

A candidate must retain at least one explicit, usable recording permission for
every newly issuable subject scope and every open historical obligation,
including imported leaves. Scope includes protocol, provisioner, population,
issuer generation and the subject's algorithm and usages. An issuer's algorithm
does not substitute for the subject profile. CRL publication permission and
permission to record a revocation are separate requirements.

`Self` authorizes a verified proof of possession of the exact historical leaf;
`Token` authorizes the provisioner's verified mandate, or the authorized ACME
account on the ACME route. Neither mode is inferred from a CSR or a boolean
request flag. KEM leaves cannot sign a certificate-key proof. ACME composite
and SLH subjects require the authorized account mode. RA bindings require
`Token`: the RA route does not accept a certificate-holder revocation proof.
Revoked and expired
leaves no longer require an open recording permission; their retained results
and CRLs remain historical evidence. An unfinished effect is not treated as
proof that no certificate exists.

The administrative `validate` response adds `admissible` and, on a coverage
refusal, `revocationLosses`, containing public scopes and diagnostic reasons.
HTTP, SDK and JSON CLI responses preserve these fields. A successful HTTP
preview is an inspection result; `admissible: false` never authorizes activation.

The same authenticated preview reports `acmeProfileWarnings` for proposed
new-issuance rows whose signature subject profile is excluded by the current
ACME provisioner. Each warning contains the public policy `scope` (population,
provisioner, generation, issuer and subject profile) and the fixed reason
`signature_profile_denied`. It uses the provisioner's existing selection rules,
including issuer-dependent defaults when `signaturePolicy` is absent, the
`issue` operation, `allowedRSABits` and `allowedECDSACurves`. A permitted
algorithm name alone does not make a forbidden size, curve or operation
issuable. These checks use the same policy predicates as request validation.
An explicit `allowedProfiles` list replaces those defaults: include every
profile needed by the population rather than only the issuer's profile.
These warnings belong to candidate preview, which inspects every generation.
Current-revision inspection, including reads filtered by generation, does not
evaluate proposed new-order compatibility.
Use matching server, SDK and CLI versions: older strict clients can reject the
additional response field instead of displaying the warning.

These warnings are an operational compatibility diagnostic, separate from
revision admissibility and revocation coverage. Preview, activation and the
low-level `IssuerRuntime.Validate` never widen provisioner permissions. An
admissible revision is not a guarantee that every ACME request can finalize.
The authenticated HTTP, SDK and CLI preview should be inspected before
activation; the low-level runtime validator alone does not inspect the
authority's live provisioner policy. Historical rows without a current binding,
revocation-only generations and denied issuance rows do not produce these
new-order warnings. Already accepted orders retain their original assignment
and policy; finalization continues to enforce both initial and current rules.
The warning checks signature profile selection, not every rendered template,
proof capability or KEM constraint. Their existing runtime controls remain in
force.

The activation guard repeats coverage checks in the revision transaction so
issuance after inspection cannot silently invalidate the check. A missing final
recording permission refuses the transition without changing the active
revision. Withdrawing one mode remains possible when another usable explicit
mode remains. No permission is invented to repair an incomplete candidate.

The internal SDK method `Authority.IsCertificateRevoked` reads the durable
recording state of an exact certificate, independently of CRL publication.
The ACME handler calls it only after authenticating the account or certificate
key. It is not a new public status endpoint and grants no revocation right.

The `bigfoot capabilities` and `bigfoot-ca capabilities` commands report the
same compiled capability catalog. Software X.509 issuance includes RSA-3072,
ECDSA P-256 and Ed25519. These entries do not establish support by a hardware
provider or by a TLS signature profile.

Coverage validation scans the registry in the existing transaction, including
closed obligations before discarding them. Its cost grows with the total
registry size, not only with the number of currently open obligations. Activation
holds the revision guard and the store write transaction during this scan;
issuance can wait for it. No activation latency bound is promised. Cancellation
is checked during traversal; no background index or coordination service is added.

A managed ACME SDK adapter must expose `AssignAuthenticatedACMEOrder`. An older
adapter exposing only `AssignACMEOrder` is refused at order creation; the server
never substitutes a provisioner-wide population for an authenticated selection.
For managed `replaces` orders the adapter must also expose
`AssignAuthenticatedACMEReplacement`. Pass the authenticated provisioner and
account IDs, the verified predecessor leaf DER and the same atomic insertion
callback. The registry guard's `AssignAuthenticatedReplacement` takes the
SHA-256 digest of the account ID in place of its text. Neither method retains
the DER. A missing selector, mismatched owner or unresolved certificate
prevents insertion. No fallback to the default group is attempted.

The historical single `Exception` field retains its snapshot expiry bound.
The `Exceptions` collection evaluates certificate-operation expiry independently;
publication exceptions continue to bound the snapshot.

Managed issuer plans reject AWS, GCP, Azure, Nebula and SSHPOP bindings because
these adapters have no managed issuance implementation. This check also applies
when reloading a stored plan; previously accepted but unusable bindings must be
removed explicitly before activation. It does not remove the ordinary provisioner
paths of an authority without a managed issuer plan.

An exact certificate absent from the managed registry returns `false` from
`IsCertificateRevoked`; this is not authorization to revoke it. The revocation
operation still requires an issued leaf and its applicable authenticated proof.

For managed native OIDC and Kubernetes service-account revocation, `Token`
requires the provisioner's normal revocation authorization and the same
verified issuing principal retained in the certificate receipt. The requested
serial or issuance ID never grants ownership. These credentials keep their
identity in `sub`; they do not substitute a certificate identifier there.
OIDC administrative checks still apply. A different principal, provisioner,
population or historical scope does not acquire a revocation right.


OIDC token revocation additionally requires an administrator who is the
original authenticated principal. It is not a revocation route for ordinary
OIDC users. Managed OIDC scopes therefore require `Self` with a signing-capable
subject; `Token` may supplement that route but cannot replace it. Candidate
inspection, activation and reopening reject token-only OIDC scopes. The server
also rejects attaching an offline SDK runtime whose current policy violates
this condition, before it opens the authority database or serves traffic.

`authority.NewIssuerRuntime` accepts an optional provisioner list for offline
adapter-specific checks. `ca.NewIssuerService` supplies the configured list.
An embedding application can supply it before preparing revisions; otherwise
attachment to `authority.Authority` checks the active revision and fixes that
list before service initialization. Only public IDs and types are retained.
Changing this bound adapter set requires a new runtime. Each later revision
is checked against the same set; binding a different set is a conflict.

A verified ACME account without the required revocation permission receives
HTTP 403 with the `unauthorized` ACME problem type. Storage failures remain
server errors; they do not become authorization denials or evidence of absence.


When administration is enabled, the provisioner IDs and types loaded from its
database must match the runtime's public declaration. This is checked before
initializing providers and on every administration reload. A mismatch fails
without replacing the in-memory collection; administration itself remains
available when the declarations match.

A persisted OIDC token-only policy is refused on reopening and the registry
is left intact. There is no automatic migration or policy grant. To correct
such a pre-release policy, stop the service and use the existing offline SDK:
construct an unattached `IssuerRuntime`, reopen the recorded revision, prepare
an explicitly approved revision with the required certificate-holder rights,
and activate it through the normal revision checks. Do not attach the old
revision to an authority or use it for issuance. Close that offline runtime,
then reopen the corrected revision through `ca.NewIssuerService`, with the
configured provisioner list. Preserve the registry and its historical records;
do not delete or recreate it to bypass the refusal.
