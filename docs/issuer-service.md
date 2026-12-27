# Starting a prepared issuer registry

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
