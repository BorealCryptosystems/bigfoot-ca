# MTC trust profiles

Bigfoot's existing `certificate.Trust` and public C2SP policy remain the strict
CA plus mirror profile. Both cosignatures use ML-DSA-44. That profile has its
own checkpoint, landmark and CRL distribution reader.

`certificate.GenericTrust` is a separate verification input for an
authority and one log. It names an authority ID, a positive policy version, a
policy expiry, the CA ID and public key, a bounded set of cosigners with roles,
algorithms and required flags, and a minimum number of distinct valid
signatures. Only ML-DSA-44 cosignatures are implemented. The CA cosigner ID
and public key must match the pinned CA identity and its signature is always
required. Duplicate approved IDs or public keys, an unsupported approved
algorithm, an invalid approved signature, a missing required signer or an
insufficient quorum cause refusal. Unrecognized cosignatures, including
GREASE, are ignored and cannot satisfy the quorum, provided the total number
of signatures stays within the policy's `MaxCosignatures` bound. The default
bound is two, so a proof with CA, mirror and GREASE needs a larger explicit
policy bound. A proof over that bound is rejected before signature selection.
The certificate's proof and ACME metadata cannot add trust anchors or change
the quorum.

`transport.GenericTrustPolicyV1` is a canonical JSON policy for that verifier.
`transport.EncodeGenericTrustPolicyV1` produces its validated canonical bytes
and CA/log state identity for independent operator approval.
It requires an explicit revocation choice. `Revocation: crl` requires a current
direct CRL in the policy; absence, expiry, invalid signature or a revoked
certificate causes refusal. `Revocation: not-required` omits CRL data and
does not check revocation. Choosing that policy requires approval of the
resulting risk by the trust authority. An absent or unknown choice, or CRL
data combined with `not-required`, is refused. The distribution mode `none`
verifies standalone certificates only. The mode `policy` additionally carries
active landmark metadata and exact trusted subtree hashes in the versioned
policy. Before publishing that policy, the trusted publisher must establish
that every subtree is consistent with checkpoints meeting the configured
cosigner requirements, as required by MTC -09 section 7.4. The verifier checks
the earliest eligible landmark, its exact subtree interval and inclusion root,
the certificate body, issuer chain and CRL when required by the policy. It
does not fetch the policy from an ACME directory or infer subtree trust from
certificate data.

Bootstrap the policy through `truststate.Store` using an independently approved
SHA-256 digest and the identity returned by
`certificate.GenericTrustStateIdentity`. Pass
`transport.ValidateGenericTrustPolicyForIdentity` to `Store.Bootstrap` and to
each authenticated update. Each update increases the version; the store's
independent high-water file detects rollback. Keep the two files in distinct
restoration domains. `transport.OpenGenericTrust` compares the durable version
and identity. Its `VerifyStandalone` and `VerifyRelative` methods recheck the
state before and after verifying a certificate. Reopen the handle after a
policy, landmark or CRL update.

The caller must explicitly supply the authority ID, expected identity,
version and approved initial digest from a trusted channel. The policy expiry
is checked on every verification; CRL freshness is checked when `crl` is
selected. A stale policy or required CRL cannot be treated as current. This
code does not establish interoperation with any third-party CA or provide a
third-party checkpoint distribution protocol.
The MTC ACME CLI selects this profile when explicitly configured; it accepts
standalone certificates and, with `Distribution: policy`, landmark-relative
certificates under the same pinned policy. Expired landmark data cannot block
standalone validation while the policy and any required CRL remain current.
Testing and qualification with real MTC -09 implementations are still
required before advertising third-party interoperability.


## Generation publication and exact anchor announcements

For a new-format trust generation, the CA can expose the read-only
`GET /internal/mtc/trust/state` on its existing private mTLS distribution
listener. Set `mtc.distribution.trustUpdateOrigin` to that listener's canonical
HTTPS origin and select `mtc.lifecycle.trustMode: "generation"` with the
independently pinned, already initialized state and anchor stores. The empty
origin disables the route. The listener's existing reader certificate allowlist,
TLS verification, deadlines, response limit and concurrency limit apply.

Publication requires a generation prepared by
`GenerationStore.PrepareGenerationForPublication`, which validates the evidence
locally and binds it to the approved service origin and public TLS SPKI. The
active generation must name that same delegated validation authority. A policy
version or possession of the TLS key alone is not validation evidence. A changed
origin/key, local-only generation, interrupted pair or expired policy produces
503; an unlisted reader receives 403. Mutations, queries and path aliases are
not accepted. GET never installs or repairs a generation, obtains proofs or
triggers a signature. Failure of this trust route does not disable the separate
historical certificate/proof resources.

`GenerationVerifier.Announcement` returns exact landmark Trust Anchor IDs from
the retained, unexpired set of that live generation. It does not derive group
IDs or import the distribution list as trust. Bind peer verification to the same
verifier, and call `Current` with the actual time before using a snapshot held
across other work. Policy or revocation changes invalidate the verifier; reopen
it explicitly. The returned version/digest describe the snapshot and are not
standalone authorization. Existing TLS connections are not retroactively closed.
