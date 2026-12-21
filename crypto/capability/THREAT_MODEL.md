<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# Capability reporting threat model

Revision 1 uses OWASP trust boundaries and STRIDE scenarios. The scope is the
shared `capability` package and the local `bigfoot` and `bigfoot-ca`
`capabilities` commands. The JSON output describes build support; it neither
authorizes an operation nor probes a token, CA, network service or deployment.

The protected assets are accurate capability claims, the JSON compatibility
contract, operator configuration, and key and token secrets. An operator or
automation reads the output. Untrusted profile, provider, environment and
repository metadata can influence the running build or protected operations;
none may be treated as qualification evidence. The build fixes Go and CGO
support, while a deployment fixes token mechanisms, trust, provisioners and
authorization. This distinction is the main trust boundary.

| Threat | Control | Evidence |
| --- | --- | --- |
| Spoofed HSM capability (S/E) | Separate compiled PKCS #11 path from a verified provider; leave generic token qualification unclaimed | CGO on/off matrix tests, real token tests and mechanism refusals |
| Misleading operation status (T/E) | Keep product paths and activation conditions separate from algorithm rows; enforce authorization in the operation itself | CLI/CA JSON equality, operation success and negative tests |
| Stale qualification (R) | Attribute test results to exact source, binary, provider and configuration | Release qualification records and binary hashes |
| Secret disclosure (I) | Emit fixed reasons and conditions; never print PIN, URI, CSR or token data | Sentinel input tests and output inspection |
| Unbounded report or implicit probe (D) | Construct a deterministic, bounded in-memory report with no I/O other than the requested output | Determinism and build tests, call graph inspection |

The invariants are that a disabled build is unavailable, an experimental
feature is labeled, and `qualifiedWith` names only a provider tested on the
relevant candidate. Unknown token or peer state remains a condition, not a
success claim. The additive `features` array preserves the existing version 1
`entries` and their meanings. The reporting command cannot replace server
side authentication, authorization or cryptographic checks.

A static summary can be mistaken for instant token or service availability.
Documentation must state this limitation. No residual risk is accepted by the
report generator or by the existence of this model.
