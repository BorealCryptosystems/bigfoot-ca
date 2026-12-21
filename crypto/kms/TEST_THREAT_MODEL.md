<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# KMS capability and PKCS #11 binding test threat model

Revision 1. This model covers the test boundary between a compiled PKCS #11
provider, an initialized token-backed manager, and the key-profile binding.
It complements `crypto/capability/THREAT_MODEL.md` as committed in
`1654ced86d7d685fe15c14caad833978f4acbe78` and
`crypto/kms/pkcs11/SOFTHSM_THREAT_MODEL.md` as committed in
`d25a74af13b2b518ccff3430ad401154c87ba026`.

The method is OWASP trust-boundary analysis and STRIDE. Protected assets are
the requested signature profile, key identity, provider identity, private key,
and truthful qualification result. An attacker can choose an invalid profile,
object URI, or unavailable native module; a test runner can inadvertently
enable or disable CGO or omit a real token. The binding crosses from caller
input through capability checks into the PKCS #11 manager. A compiled provider
does not imply an initialized manager or a supported token mechanism.

| Threat | Invariant and control | Negative test evidence |
| --- | --- | --- |
| Wrong profile accepted (S/T) | Match the requested profile to the public key before a PKCS #11 operation. | A mismatched ML-DSA or SLH-DSA profile is refused with a profile error. |
| Uninitialized manager treated as a token (S/E) | A manager without a native backend fails closed; no software signer is selected. | A matching profile on an empty manager reports unavailable PKCS #11 backend. |
| Compiled provider reported as tested token (R/E) | Capability admission checks only compilation; token mechanism qualification requires a separate real-module test. | CGO-off returns `not_integrated`; CGO-on admits the provider to the runtime gate, while SoftHSM rejects unavailable PQ mechanisms. |
| Unknown KMS provider accepted (E) | Reject providers other than the documented soft KMS and conditional PKCS #11 path. | Each unknown provider returns `provider_not_verified` before use. |
| Secret or token state leaked by tests (I) | Unit tests use no PIN or token and never print key material; real-module tests use an ephemeral token and redacted errors. | Inspect assertions and logs for non-disclosure; real SoftHSM run is separate. |
| A platform fixture masks a real defect (D/R) | Attribute Unix permission and network-service tests to a native filesystem and an explicit external-service condition. | Repeat failures on Linux-native storage; record external-test skips rather than a fictitious pass. |

These unit assertions do not qualify a token. No runtime algorithm, mechanism,
provider fallback, public API, or cryptographic invariant is changed by a
fixture correction. The residual risk of a malicious or unavailable native
module remains subject to the real-token tests and operator-controlled module
path in the SoftHSM model; this document does not accept that risk.
