# Preparing issuer distinguished-name continuity

Issuer names are distinct by default. To reuse an issuer's distinguished name
with another key, prepare a continuity dossier for one predecessor, successor
and exact proposed revision. The local commands below inspect and archive that
dossier. They do not sign certificates or CRLs, fetch evidence, change CRL
ownership, prepare a revision or activate an issuer. There is no HTTP equivalent:
approval of local custody and external rehearsal evidence belongs to the operator.

Stop all writers and retain exclusive control of the registry, configuration,
dossier and their parent directories. Use the public `registry.Config` retained
independently at initialization. Do not substitute configuration inferred from
an untrusted store. The registry opens through nosql with its selected local
bbolt, Badger v1 or Badger v2 driver.

## Public dossier

Encode `ca.IssuerContinuityFile` with Go's `encoding/json`. Its top-level keys
are `request`, optional `proposal`, and optional `proof`. Nested registry structs
use their exported field names. UUIDs are strings, `registry.Digest` values are
32-byte JSON integer arrays, and DER byte slices are base64 strings. The command
output instead uses lowercase hexadecimal digests. Do not confuse these formats.
Unknown fields, duplicate names (including case variants) and trailing JSON are refused.

| Value | Required content |
| --- | --- |
| `request` (`registry.ContinuityRequest`) | Authority, epoch and current revision; exact source path and CRL scope; distinct successor generation and key reference; independently pinned anchor and ordered public intermediate certificates; explicit continuity mode, IDP, aliases, history bound and required client configuration digests. |
| `proposal` (`registry.Proposal`) | Complete proposed revision: exact expected revision and previous candidate, authority, epoch, policy, approval, participants, issuers, bindings and any closure or reversible-retirement declarations. The successor path, scope, key reference and `ContinuityFrom` must agree with the request. |
| `proof` (`registry.ContinuityProof`) | Exact candidate digest, operator attribution, source change and use count, previous and isolated producers, exclusion evidence, parent CRL, isolated trial leaf and CRL, and authenticated client readings. Required for `prepare`; optional for `check`. |

`MaxUses` is a positive bound on the historical issuances reviewed, not permission
to truncate that history. `MaxAgeSeconds` is the parent's evidence policy in
seconds, with zero selecting the recorded-evidence policy. Required client
configurations are distinct digests, between 1 and 16. The registry enforces its
certificate-chain, record and evidence limits in addition to `--max-input-bytes`.
Choose a positive byte limit that fits the actual dossier; the examples use 4 MiB.

`Mode` is `continuous` for the same population, distribution URLs and CRL counter,
or `partitioned` for distinct distribution points and signed issuing distribution
points. An unchanged name alone is insufficient. Series, key identity, parent
evidence, historical revocation and rejection of the other issuer's CRL must
remain unambiguous. These commands validate the existing continuity contract;
they do not establish a new trust anchor or waive activation checks.

## Inspect, rehearse and approve

1. Create a file containing `request` only. Inspect it to compute the target
   certificate path and CRL scope without registering the target.
2. Add the complete `proposal`, using those exact target references. Its contents
   must match the revision that will subsequently be prepared, including policy,
   approval, previous candidate and participant ordering. Inspect again to obtain
   the candidate digest. Inspection validates the proposal's base and structural
   binding; it does not admit the rehearsal evidence or authorize activation.
3. Collect the isolated trial leaf, trial CRL, parent evidence and reports for
   each required client and URL. Reports bind the candidate, leaf, accepted CRL,
   rejected CRL and report digest. Authenticate their provenance and the operator's
   exclusion evidence outside the JSON document. Arbitrary nonzero hashes are
   not authentication. Add the resulting `proof`.
4. Independently review the entire dossier and retain its SHA-256. A change to
   any bytes requires a new approval fingerprint. Retain the original public
   reports with the dossier; the file fingerprint does not authenticate a caller.

```sh
bigfoot ca issuer continuity inspect /etc/bigfoot-ca/continuity.json \
  --offline --registry-dir /var/lib/bigfoot-ca/issuers \
  --registry-config /etc/bigfoot-ca/registry.json \
  --max-input-bytes 4194304 --timeout 300s --json
```

Output identifies `document`, `generation`, `version`, `chain`, `scope` and, when
the proposal is present, `candidate`. The document digest is SHA-256 of the exact
file. The candidate digest is the registry's canonical typed proposal reference;
it is not interchangeable with the document digest. No private key or credential
belongs in this file or its reports.

## Prepare and observe

Supply the independently approved file digest, not an automatically trusted
digest obtained from an unreviewed file:

```sh
bigfoot ca issuer continuity prepare /etc/bigfoot-ca/continuity.json \
  --offline --registry-dir /var/lib/bigfoot-ca/issuers \
  --registry-config /etc/bigfoot-ca/registry.json \
  --max-input-bytes 4194304 --timeout 300s \
  --fingerprint '<approved lowercase SHA-256 of the complete file>' --json

bigfoot ca issuer continuity check /etc/bigfoot-ca/continuity.json \
  --offline --registry-dir /var/lib/bigfoot-ca/issuers \
  --registry-config /etc/bigfoot-ca/registry.json \
  --max-input-bytes 4194304 --timeout 300s --json
```

`prepare` verifies the dossier and archives its public continuity evidence. A
second preparation of an already current dossier is refused. After a lost output,
timeout or any other error, use `check` to observe the durable dossier. Never infer
that an error means no write occurred. `check` revalidates existing evidence; it
does not repair it, repeat signing, transfer publication or activate a revision.
Its success can become stale after another issuance, revocation, publication,
parent-status change or expiry. A failed check is not permission to repeat a PKI
effect. A new rehearsal, when needed, must have independently approved evidence.

The proposal must still be based on the current revision. After activation changes
that base, these preparation commands refuse the old proposal; use the ordinary
issuer status and retained evidence to inspect the activated revision.

The SDK exposes `InspectIssuerContinuity`, `PrepareIssuerContinuity` and
`CheckIssuerContinuity`. The caller owns the opened store and closes it. It also
owns authorization, exclusive custody and external-report authentication. Returned
errors preserve context cancellation and registry causes through `errors.Is`.
`registry.ErrConflict` covers incompatible or stale bindings and an already
prepared dossier; `ErrIssuerServiceFile` covers malformed files and approval
fingerprint mismatch. A failure never grants signing or activation rights.

`--timeout` defaults to 300 seconds. It is a supervision limit checked between
synchronous store calls, not a guaranteed wall-clock cancellation of an in-flight
transaction. Preparation may have completed before an error is returned. The
commands make no network calls and accept no automatic retry or recovery mode.
Full deployment interoperability still requires exercising the actual clients,
chains and publication endpoints; a local dossier check does not certify them.

## Changing a group's issuer

Use [per-certificate routing](issuer-service.md#per-certificate-routing)
when both generations must continue issuing. Keep an authorized signer
and a valid publication scope for each active generation. A scheduled
renewal can retain the holder SPKI and select another signing generation.
Check the returned chain and distribution point against that target. A
group movement changes neither the leaf nor the original scope.

A transfer of a common CRL places the former issuer in revocation-only
service. Such a transfer cannot demonstrate continued classical issuance.
Check the original population, key status, continuity dossier and all
unexpired obligations before retirement.
