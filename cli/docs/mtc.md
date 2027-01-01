# Merkle Tree Certificate verification

MTC is experimental. Run its issuing authority in a separate, non-production
instance; combining X.509 and MTC issuing roles in one instance is unsupported.

The [MTC server guide](../../certificates/mtc/README.md) covers trust
identities, independent stores and the Bigfoot CA 0.4.0 first start.
MTC verification requires its own trust configuration. Set the shell
variables below to your deployment's public identifiers, trusted file paths
and resource limits. Key variables contain paths only.

## ACME certificate profile

An ACME directory backed by an MTC provisioner advertises `mtcshortlived`
in `meta.profiles`. A client may send `"profile":"mtcshortlived"` in
`newOrder`; the selected profile is returned in order responses and remains
bound to the order through finalization. The MTC provisioner determines the
certificate validity period, subject to the issuer's validity limits. The
profile name does not set a universal lifetime.

An MTC order without `profile` follows the provisioner's existing issuance
path. An unknown profile, a malformed profile value, or `mtcshortlived` on
an ACME provisioner without a matching MTC issuer is rejected with the ACME
`invalidProfile` problem. This profile does not change the certificate
format or the trust policy needed to verify an MTC.

For HTTP-01, `bigfoot certificate issue-mtc` starts a standalone listener
on port 80 by default. Behind a forwarding proxy, use `--http-listen` to
select the local address and port. The CLI binds the socket before asking
the CA to validate the challenge. If binding fails, validation stops and
the order receipt remains available for diagnosis. Each listener serves
only its own challenge path. Use `--webroot` instead when a trusted HTTP
server already serves the challenge directory.

## Offline MTC CA intermediate

`bigfoot ca init --mtc-ca-certificate` creates one public MTC CA
intermediate without starting a CA or generating a key. Supply an existing
self-signed PKIX root certificate and matching signing key, plus the PEM
ML-DSA-44 public key of the already configured MTC cosigner. The root key
signs the certificate; the MTC cosigner key is never used to sign its
TBSCertificate. The CA startup and PKIX validator reject a chain in which
any certificate signs a TBSCertificate with the cosigner key, including a
certificate made by another tool.
At startup, this refusal identifies reuse of the cosigner key in the PKIX
certificate path; other chain failures retain the general invalid-certificate
error.

```sh
bigfoot ca init --mtc-ca-certificate mtc-ca.pem \
  --root root.pem --key root-key.pem \
  --mtc-ca-public mtc-cosigner-public.pem \
  --mtc-ca-id "${MTC_CA_ID:?}" --mtc-log-number 1 \
  --mtc-max-entries 281474976710655 \
  --mtc-prefix-url https://ca.example.test/mtc \
  --mtc-not-before 2027-01-01T00:00:00Z \
  --mtc-not-after 2028-01-01T00:00:00Z
```

`--mtc-ca-id` is the standard Base64 encoding of the DER RELATIVE-OID
contents used in the MTC configuration, not a display name. Repeat
`--mtc-prefix-url` for additional canonical HTTPS CA prefixes; the command
accepts 1–16 URLs of at most 2048 bytes each. The log number is 1–65535 and
the capacity is 1–(2^48−1) entries. The critical draft-09 `id-pe 38` extension
authorizes exactly `[N·2^48, N·2^48+maxEntries-1]`. The noncritical C2SP
mtc-tlog v0.2.0 extension contains the supplied prefixes. The subject key
identifier is the binary CA ID, as recommended by draft-09 §5.5. Both RFC3339
validity times must fit within the root certificate validity. Use
`--key-password-file` when the root key is encrypted; it is refused for a
plaintext key. The root must have a subject key identifier so the
intermediate can carry an authority key identifier. The output path must
not exist; the command writes only one PEM `CERTIFICATE` and refuses
incompatible `ca init` options. Keep the root signing key in its offline
custody domain. The configured CA startup verifies the intermediate against
its root trust, CA ID, cosigner key, exact log capacity and public prefix.
The output file is synchronized before it is linked into place. The parent
directory is not synchronized by this command, so a crash immediately after
success can still require verifying or recreating the file.
An existing certificate whose capability covers a different serial range
must be replaced with one signed by the configured root before enabling
this configuration; the command does not rewrite or reissue certificates.

## Verify an MTC offline

`bigfoot certificate verify-mtc` verifies either representation without
network access. It never falls back to ordinary X.509 path verification.
Standalone is the default. Omit both trust-state paths in this mode.

```sh
bigfoot certificate verify-mtc certificate.pem \
  --trust-policy mtc-trust.json
```

The standalone trust policy is the versioned JSON accepted by
`mtc/transport.DecodeTrustPolicy`. It must specify the exact CA and mirror
identities and public keys, log number, revocation policy, resource bounds,
and either a pinned CA key or a complete PKIX trust path. This file is an
operator-controlled trust input; certificate properties delivered with an
ACME response cannot replace it. The policy is checked at verification time
with the current time. A missing or invalid policy causes a refusal.

The certificate input may be DER or PEM. A PEM response may begin with
`CERTIFICATE PROPERTIES`; its trust anchor ID must equal the policy CA ID.
Any following CA chain must match the exact certificates in the policy.
Unknown PEM blocks, extra text and mismatched chain entries are refused.
When the ACME service returns its configured MTC issuer certificate,
provide `retrieve-mtc` with a PKIX policy that independently pins this
issuer and its trust path. For a TLS server certificate, set the expected
server identity and server authentication usage. A direct-key policy
alone cannot validate an accompanying issuer chain.

`--max-policy-bytes` caps the policy read, including its encoded CRL; its
initial default is 256 KiB, the effective Go TLS certificate message bound
chosen for the project's initial MTC profile. This is an operational file
limit, not a normative limit on trust policy JSON. Increase it explicitly if
the configured policy is larger.
`--max-input-bytes` caps the encoded certificate file read. Its default is
derived from the policy's certificate and chain bounds, with room for PEM
encoding and a CertificatePropertyList; set it explicitly to tighten the
limit. These maxima do not preallocate buffers. A file near either cap may
use additional memory during JSON, PEM and certificate parsing.

The command returns zero only after the certificate, Merkle proof, CA and
mirror signatures, time, name, usage, revocation and configured trust mode
have passed validation. An invalid input or unsupported Go toolchain returns
a nonzero status. Standalone validation requires Go 1.27.5 or a newer qualified toolchain.

`bigfoot certificate bootstrap-mtc-trust` initializes the two durable trust
files used by the MTC distribution validator. The operator supplies the exact
policy version and SHA-256 digest through an independent trusted channel:

```sh
bigfoot certificate bootstrap-mtc-trust mtc-trust.json \
  /var/lib/bigfoot/mtc-trust.db /var/lib/bigfoot-anchor/mtc-trust.db \
  --policy-version 1 --policy-sha256 "${MTC_POLICY_SHA256:?}"
```

The command checks the digest and complete policy before opening either
state file. The paths must differ and belong to separate restoration domains.
The two files contain trust policy and antirollback state, not private keys;
protect both against unauthorized modification and preserve their separate
backup histories. Existing state cannot be bootstrapped again. Losing one
file after use causes a refusal and requires an explicit recovery procedure;
rerunning bootstrap does not restore trust. `--max-policy-bytes` sets the
maximum policy read in bytes. This command prepares durable trust state; the
CLI path that retrieves landmark-relative certificates requires its own
explicit options; bootstrap alone does not activate it.

For offline relative verification, obtain an independently authenticated
generic v1 policy containing the trusted landmark subtrees. Pin it once
with `bootstrap-mtc-trust --local-landmarks` using its authenticated version
and digest and two new, independently protected paths. Verify with the
same policy bytes and those existing paths. No checkpoint is downloaded.

```sh
bigfoot certificate verify-mtc relative.pem --representation landmark-relative \
  --trust-policy local-landmarks.json --trust-state-config "${LOCAL_STATE:?}" \
  --trust-state-anchor "${LOCAL_ANCHOR:?}"
```

For public distribution, bootstrap a separate version-2 policy without an
embedded CRL using `bootstrap-mtc-trust --public`. The public and
`--local-landmarks` bootstrap modes are mutually exclusive. A policy
received in a certificate download cannot replace the operator's pins.

## Retrieve an MTC

`bigfoot certificate retrieve-mtc` uses standalone by default. To retrieve
the landmark-relative alternative from the same ACME order, select
`--representation landmark-relative` and supply the two existing trust-state
paths, the private distributor's HTTPS origin, its TLS root and a client
certificate/key pair. The distribution timeout, maximum checkpoint age,
future clock skew, checkpoint and landmark response bytes, active landmark
count and tile-request count must be set explicitly; there are no silent
resource defaults for this mode. All byte values refer to encoded responses.
The file supplied by `--trust-policy` establishes the CA/log/mirror identity
for opening the store; the current durable snapshot governs validation.

```sh
bigfoot certificate retrieve-mtc "${DIRECTORY_URL:?}" "${ACCOUNT_URL:?}" \
  "${ACCOUNT_KEY_FILE:?}" "${ORDER_URL:?}" "${OUTPUT_FILE:?}" \
  --root "${ACME_TLS_ROOT:?}" --trust-policy "${POLICY_FILE:?}" \
  --representation landmark-relative \
  --trust-state-config "${CONFIG_STATE_FILE:?}" \
  --trust-state-anchor "${ANCHOR_STATE_FILE:?}" \
  --distribution-url "${DISTRIBUTION_ORIGIN:?}" \
  --distribution-root "${DISTRIBUTION_TLS_ROOT:?}" \
  --distribution-client-cert "${MTLS_CLIENT_CERT:?}" \
  --distribution-client-key "${MTLS_CLIENT_KEY_FILE:?}" \
  --distribution-timeout "${DISTRIBUTION_TIMEOUT:?}" \
  --max-checkpoint-age "${MAX_CHECKPOINT_AGE:?}" \
  --max-future-skew "${MAX_FUTURE_SKEW:?}" \
  --max-checkpoint-bytes "${MAX_CHECKPOINT_BYTES:?}" \
  --max-landmark-bytes "${MAX_LANDMARK_BYTES:?}" \
  --max-active-landmarks "${MAX_ACTIVE_LANDMARKS:?}" \
  --max-tile-requests "${MAX_TILE_REQUESTS:?}"
```

Use durations such as `30s` for the timeout, age and skew. Supply
`--password-file` with the protected password path for an encrypted ACME
account key. The CLI verifies the primary standalone certificate and requires exactly one
validated same-origin ACME alternate link. A malformed `Link` header or
multiple alternatives refuse selection. It compares the serial and exact TBS,
then verifies the relative proof and the advertised landmark properties against
an authenticated subtree. A `202` response, missing link, mismatched
properties, inaccessible distributor or failed trust check leaves no output
file. The private distributor requires mTLS. The client key is read from the
operator's file and used in memory; the CLI creates no persistent copy.

For public retrieval, use the reader settings below with `--public`.
The ACME directory and account still identify the original order.


### Retrieve with a complete trust generation

For a new-format instance, `retrieve-mtc --generation` opens an existing
coherent generation pair. Supply the independently approved instance pin and
its SHA-256, the exact active canonical generation document, the two existing
state paths and a log number. It never migrates or bootstraps a store, installs
a policy, or repairs an interrupted pair. Initialize separately with
`bootstrap-mtc-trust --generation` and its approved policy version/digest.

```sh
bigfoot certificate retrieve-mtc "${DIRECTORY_URL:?}" "${ACCOUNT_URL:?}" \
  "${ACCOUNT_KEY_FILE:?}" "${ORDER_URL:?}" "${OUTPUT_FILE:?}" \
  --generation --source files --instance-pin "${INSTANCE_PIN_FILE:?}" \
  --instance-pin-sha256 "${APPROVED_PIN_SHA256:?}" --log-number 1 \
  --root "${ACME_TLS_ROOT:?}" --trust-policy "${GENERATION_FILE:?}" \
  --trust-state-config "${CONFIG_STATE_FILE:?}" \
  --trust-state-anchor "${ANCHOR_STATE_FILE:?}" \
  --representation landmark-relative --crl-file "${CURRENT_CRL_DER:?}"
```

The generation's `Distribution` selects the source by default. To use a
different approved source for this request, pass `--source` with its exact name.
The command above explicitly selects `files`. With `Distribution` set to `files` and the continuity policy
authorizing both `files` and `ldp-amendment-v3`, use
`--source ldp-amendment-v3` instead for the relative retrieval above. This does not
create a second checkpoint history. An unknown or unauthorized source
fails before retrieval. The value `none` is a policy mode and cannot be selected
with `--source`. A failed request never changes channels automatically.
A second request may explicitly select another approved source. This local
reader choice cannot change the CA's private lifecycle channel.

When continuity is enabled, both representations need the exact interval
and root from an authorized subtree. The requested representation never
changes this rule. A standalone certificate's own quorum is insufficient.
When the evidence is absent or expired, retrieval fails without trying a
different source. The same restriction applies to an ordinary cached
verification while a log is frozen. `verify-mtc --generation` reads local
state only. It requires an active retained match for a covered certificate
and checks the current time and trust state again before returning.

| Mode | Relative verification and covered standalone retrieval |
|---|---|
| `files`, `trusted-update` | Use the already validated retained roots; no distribution request. |
| `none` | Standalone verification outside the continuity profile only. |
| `c2sp-private` | Use the private mTLS and explicit C2SP limits shown above. |
| `c2sp-public` | Use endpoints/TLS roots in the generation and explicit C2SP limits; the CRL is fetched from its exact URL, so omit `--crl-file`. |
| `ldp-amendment-v3` | Use the generation's approved LDP URIs, CIDRs, TLS roots, timeout and bounds; no CLI C2SP overrides. |

Do not combine `--generation` with `--public`. In CRL mode, all modes other
than public C2SP require `--crl-file`; its signature, identity, validity and
monotonic status are checked before use. Omit that option only for an explicitly
approved `Revocation: not-required` policy. The default file-lock wait is
300 seconds and can be selected with `--trust-lock-timeout`; it is a maximum
wait, not a performance commitment. Generation retrieval holds
exclusive locks on both trust files during ACME and distribution calls.
Concurrent users of these files can reach their lock deadline while
a request is in progress. The usual byte limits still apply.

Retrieval reads the existing ACME order with its original account key. The
relative representation must have the exact TBS and serial of the primary
issuance. Generation-relative output contains only the verified certificate
and configured chain; it does not copy `CERTIFICATE PROPERTIES` from the
unattested distribution metadata into a trust-anchor announcement. A later
process must validate that relative proof under its own active generation;
the file alone does not install trust. Standalone retrieval without the
continuity profile needs no landmark acquisition. With the profile enabled,
`c2sp-private` requires the same mTLS connection options for either representation.
The public C2SP and LDP modes use the same distribution settings for both.
Failures retain their SDK diagnostic and leave no new certificate output.
The command never overwrites an existing file. A
`HEAD_ADVANCED` diagnostic with a failure means a checkpoint was already
committed before the certificate or output was rejected. Do not reset the
reader or replay the submission. This final local diagnostic can run after
cancellation for up to the configured file-lock timeout. It cannot write
state or authorize delivery.

The experimental LDP v3 mode requires the continuity profile. The same
profile can be enabled without LDP. It scopes each checkpoint to the existing
local trust domain, pinned CA instance and log. The CLI never supplies an
older prefix proof and refuses older LDP checkpoints. The SDK can verify
an older relative certificate when policy allows it and an independent
prefix proof binds it to the committed head. That decision applies only to
the given certificate. Neither path moves the head backwards or installs
the observed roots as anchors.
See the [wire, continuity and failure contract](../../certificates/mtc/ldp/README.md).

### Review a trust change

To inspect a policy change, supply the proposed generation, its independent
digest and version, and the pin of the current instance. For example, to
compare a local policy with an existing generation, run

```sh
bigfoot certificate bootstrap-mtc-trust --generation --preview \
  --instance-pin "${INSTANCE_PIN_FILE:?}" --instance-pin-sha256 "${APPROVED_PIN_SHA256:?}" \
  --policy-version "${NEXT_VERSION:?}" --policy-sha256 "${NEXT_POLICY_SHA256:?}" \
  "${NEXT_GENERATION_FILE:?}" "${CONFIG_STATE_FILE:?}" "${ANCHOR_STATE_FILE:?}"
```

For a delegated proposal include its validation mode, origin and role.
Comparison checks the structure, instance and approved digest. It lists
the changed fields, policy digests, cosigner identities and key fingerprints,
quorum, sources and continuity settings. Compare both approved documents
for the exact values of any changed field.

Preview opens only an existing coherent pair for inspection. It refuses a
new or incomplete pair and leaves both files unchanged. It never prepares
the transition, contacts a service or validates a proof. Omit evidence,
publication certificates and transport credentials for preview. To apply,
repeat the command without `--preview` and supply all proof and validation
options required by the selected mode. Application verifies them independently.

### Check or apply an offline checkpoint

Use an existing generation with continuity enabled and `files` authorized.
Supply a canonical `GenerationLiveEvidenceV1` JSON packet bound to its instance,
generation digest, version and log. The packet uses `Source` set to `files`,
the zero-valued landmark, no subtree proofs, and the signed checkpoint plus
its required prefix proof. The command reads the previous head locally.
It cannot install a generation, approve a subtree or refresh a CRL. When
revocation requires a CRL, add `--crl-file` with the already anchored DER
to both calls. Use generation retrieval with the same signed CRL before
submission to anchor it. This standalone import command never refreshes
revocation and cannot install a new CRL offline. The policy, pin and packet each use the configured
`--max-policy-bytes` bound.

```sh
bigfoot certificate mtc-trust-checkpoint --preview --log-number 1 \
  --instance-pin "${INSTANCE_PIN_FILE:?}" --instance-pin-sha256 "${APPROVED_PIN_SHA256:?}" \
  "${PACKET:?}" "${CONFIG_STATE_FILE:?}" "${ANCHOR_STATE_FILE:?}"
bigfoot certificate mtc-trust-checkpoint --apply --log-number 1 \
  --instance-pin "${INSTANCE_PIN_FILE:?}" --instance-pin-sha256 "${APPROVED_PIN_SHA256:?}" \
  "${PACKET:?}" "${CONFIG_STATE_FILE:?}" "${ANCHOR_STATE_FILE:?}"
```

Preview opens both domains read-only. Apply validates again, reports
whether the head advanced or was confirmed at the same size, and can
record an authenticated divergence instead of accepting a checkpoint.
If the journal is already frozen, apply can add evidence for another
contradiction after reopening. It still reports a refusal and never releases
the journal. A covered replay also denies acceptance. Inspect the pending
conflict locally before approving any resolution. See the
[reader recovery example](../../docs/mtc-continuity/reader.md#recovery-and-historical-evidence).
If both writes complete but the final observation fails, the command fails
with both `HEAD_ADVANCED` and `GENERATION_OBSERVATION_FAILED`. It prints
no acceptance message. Do not resubmit the packet. Inspect the durable
state locally before any further action. To explicitly export the binary
heads for local inspection, use `bigfoot certificate mtc-trust-heads` with
the same pin options and the two state paths. Treat this export as potentially
identifying. No checkpoint history is sent to a server by this procedure.

## Revoke an MTC

Choose one command for the certificate being revoked. Both representations
identify the same issuance. An existing authorized ACME account must sign
the revocation. The CLI validates the certificate and Merkle proof before
opening the account. It does not register a new account.

For a private standalone certificate, the policy contains the proof
verification inputs. Use no distribution or trust-state options.

```sh
bigfoot certificate revoke-mtc "${DIRECTORY_URL:?}" "${ACCOUNT_URL:?}" \
  "${ACCOUNT_KEY_FILE:?}" standalone.pem --root "${ACME_TLS_ROOT:?}" \
  --trust-policy "${POLICY_FILE:?}"
```

For a private landmark-relative certificate, the reader must obtain an
authenticated subtree. Use the existing state and bounds for the same
distribution as retrieval. This example also authenticates to the ACME
service with a distinct TLS identity.

```sh
bigfoot certificate revoke-mtc "${DIRECTORY_URL:?}" "${ACCOUNT_URL:?}" \
  "${ACCOUNT_KEY_FILE:?}" relative.pem --root "${ACME_TLS_ROOT:?}" \
  --client-cert "${SERVICE_CERT:?}" --client-key "${SERVICE_KEY:?}" \
  --trust-policy "${POLICY_FILE:?}" --representation landmark-relative \
  --trust-state-config "${CONFIG_STATE_FILE:?}" \
  --trust-state-anchor "${ANCHOR_STATE_FILE:?}" \
  --distribution-url "${DISTRIBUTION_ORIGIN:?}" \
  --distribution-root "${DISTRIBUTION_TLS_ROOT:?}" \
  --distribution-client-cert "${MTLS_CLIENT_CERT:?}" \
  --distribution-client-key "${MTLS_CLIENT_KEY_FILE:?}" \
  --distribution-timeout "${DISTRIBUTION_TIMEOUT:?}" \
  --max-checkpoint-age "${MAX_CHECKPOINT_AGE:?}" \
  --max-future-skew "${MAX_FUTURE_SKEW:?}" \
  --max-checkpoint-bytes "${MAX_CHECKPOINT_BYTES:?}" \
  --max-landmark-bytes "${MAX_LANDMARK_BYTES:?}" \
  --max-active-landmarks "${MAX_ACTIVE_LANDMARKS:?}" \
  --max-tile-requests "${MAX_TILE_REQUESTS:?}"
```

For either representation with public distribution, add `--public`,
use the pinned public policy and both public trust-state paths, and set
the same timeout, age, skew, byte, landmark and tile limits. Remove
`--distribution-url`, `--distribution-root` and both
`--distribution-client-*` flags. The policy selects the public source.
Only public readers accept `--max-entry-bundle-bytes`. The public
standalone reader checks current trust. The relative reader also verifies
the subtree. An incompatible option is rejected even if its value is empty.

`--root` authenticates the ACME service. If that listener requires mTLS,
supply `--client-cert` and `--client-key` for either command. Use
`--client-key-password-file` for an encrypted service key and
`--password-file` for an encrypted ACME account key. Neither credential
replaces the private distributor's own mTLS pair. Omit `--reason` to use
server policy or supply a supported RFC 5280 reason code. A successful
response does not establish that a new CRL is available. After response
loss, check the revocation record and published CRL separately. Absence
from a CRL alone cannot establish that the request failed.

## Renew or rekey an MTC

`bigfoot certificate issue-mtc` can submit an experimental old-key proof
for `renew` or `rekey` after the normal ACME authorization of a new order.
Use `--lifecycle-operation renew` or `rekey` with
`--previous-certificate`, `--previous-key` and `--trust-policy`. The
previous certificate file is the exact DER or verified MTC PEM bundle; the
key file must contain its signing key. An encrypted key can use
`--previous-key-password-file`. The CLI verifies the previous MTC proof
and key match before opening the account, then binds a fresh JWS to the
account, order, provisioner, CA identity, operation and CSR. The server
independently checks revocation, proof freshness, authorization and replay.

When the ACME directory advertises `renewalInfo`, `issue-mtc` reads the
suggested renewal window for an unexpired verified previous certificate before
creating the order. It prints the window, the next suggested check interval
and a validated HTTPS explanation URL when the server supplies one,
then sets `newOrder.replaces` to that certificate's ARI identifier. If the
previous certificate is expired, it skips the ARI GET but still sends
`replaces`; the CA decides whether that renewal is allowed. The window is
advisory for this manual command: an operator may proceed outside it for an
urgent renewal or rekey. If the ARI lookup fails, the command warns and
continues with the canonical `replaces` identifier. It still refuses any order
response that omits or changes the requested identifier. If the directory
does not advertise ARI, the command continues without `replaces` and refuses
an unexpected identifier in an order response.

The previous representation defaults to `standalone`. For
`--representation landmark-relative`, supply the same trust-state,
private distribution mTLS credentials and explicit checkpoint bounds
used by private `retrieve-mtc`. The CLI validates the authenticated
subtree before signing. `issue-mtc` does not accept `--public`. The `--max-proof-bytes` and `--max-proof-header-bytes` flags are
byte maxima for the encoded old-key JWS, initially 64 KiB and 16 KiB;
the CA's configured maxima can be lower. The old signing key is read into
memory and is not copied to a new persistent file. A valid prior
certificate alone never authorizes renewal or rekey: the ACME account,
challenge and server provisioner policy must also pass.


## Inspect current generation anchor IDs

For a new-format trust generation, inspect the exact retained landmark IDs:

```sh
bigfoot certificate mtc-trust-anchors config-state.db anchor-state.db \
  --instance-pin instance.json --instance-pin-sha256 APPROVED_SHA256 \
  --log-number 1
```

The JSON output contains the policy version/digest, CA ID and hexadecimal
`trustAnchorIds`. It excludes expired or removed landmarks and does not announce
landmarks merely listed by a distribution endpoint. Supply `--crl-file` when the
policy requires a current CRL already anchored in the store. Missing, foreign,
interrupted, expired or mismatched state is refused. `--max-policy-bytes` bounds
input decoding; `--trust-lock-timeout` bounds file-lock acquisition (300 seconds
by default, not an expected duration).

This command opens existing local bbolt files read-only through nosql. It does
not contact the network, update trust, create stores or repair a torn pair.
Its output is an inspection snapshot, not reusable verification authorization.
For a live TLS integration, retain the SDK generation verifier through peer
validation rather than copying this JSON into an indefinitely cached policy.


## Prepare a generation for a private update service

The service operator can use `bootstrap-mtc-trust --generation` with
`--validation-mode delegated`, the independently approved `--validation-origin`,
`--validation-role subtree-validation-authority`, `--validation-spki-sha256` and
`--publication-certificate <public-TLS-leaf>` to prepare the source generation
locally. Supply the same explicit policy version/digest, instance pin and
continuity/checkpoint evidence required for a generation transition.

For a delegated continuity policy, each log with retained subtrees requires
`ValidatedCheckpointV1` in the canonical generation document. Set `Log`,
`Size` and `Root` to the exact checkpoint used for subtree validation before
approving the digest. The publisher and recipient must supply evidence for
that same checkpoint. An advance at the publisher leaves the approved target
unchanged. Omit the field for logs without retained subtrees, local validation
and policies without continuity.

`--publication-certificate` accepts DER or a single PEM public TLS certificate.
It does not load a private TLS key or make a network request. The command checks
the leaf's hostname, validity and pinned SPKI and actually validates the subtree
evidence locally before installation. It refuses remote client-credential flags
in this mode. Without this flag, delegated bootstrap retains its existing
one-GET mTLS acquisition behavior. This prepares trust state only; enabling the
server's read-only route separately requires `mtc.distribution.trustUpdateOrigin`
and generation lifecycle configuration on the existing private listener.
