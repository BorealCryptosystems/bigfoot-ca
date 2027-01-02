# Bigfoot CA changelog

This is the changelog for the Bigfoot CA repository as a product. The historical [`certificates/CHANGELOG.md`](certificates/CHANGELOG.md) and [`cli/CHANGELOG.md`](cli/CHANGELOG.md) are retained as upstream Smallstep histories and are not Bigfoot CA release notes. License and contributor attributions remain in their original files and in the package notices.

## 0.4.0 — independent issuer and subject profiles

- Add [certificate groups](docs/population-administration.md), independent
  issuance, renewal and rekey schedules, explicit migration between permitted
  issuers, algorithm restrictions, expiring exemptions and audited return to
  the original group on compliant rekey. Omitted policies retain the existing
  issuer checks. A gap in an active schedule denies the operation.
- Store large issuer revisions, policy documents and movement manifests in
  verified pages. Configure `maxPopulationPrincipals` per explicit identity
  list. The default remains 4,096. Group membership is recorded per issued
  certificate outside those lists. Upgrade all readers before activation.

- Add [portable Linux server and CLI archives](INSTALL.md#portable-linux-archives) for 386, ARMv6, ARMv7, ARM64, MIPS, MIPS64 and PPC64LE. These builds omit CGO, PKCS #11, the YubiKey KMS and the four Brainpool profiles. Configure Badger v2 with `FileIO` before first start on 32-bit MIPS. DEB and RPM packages remain Linux amd64 only.

- Include curve, RSA-size and issuance-operation restrictions in ACME previews; run the associated regressions on every CI build profile and reject missing or skipped evidence.
- Confirm an already published ACME result when concurrent finalization changes the quota during transaction preparation; preserve failures for incomplete results and inconsistent quotas.
- Report ACME subject-profile conflicts in [issuer revision previews](docs/issuer-service.md), without changing provisioner permissions or finalization checks. Update the SDK and CLI with the server to decode the additional diagnostic.
- Correct MTC configuration and restart tests, preserve real store capabilities in ACME interruption tests, distinguish schema length and content errors, and keep standalone wolfSSL peers out of Go's CGO source selection.

- Choose [explicit SoftKMS or local encrypted keys](docs/composite-signing-ca.md#choose-a-key-manager) for all 18 composite CA profiles on builds with the required algorithms.
- Restore [inherited renewal policy](docs/signature-subjects.md#renewal-overrides) with `--reset-disable-renewal`. A provisioner update without either renewal flag keeps its stored setting.
- Verify and [revoke standalone or landmark-relative MTCs](cli/docs/mtc.md#revoke-an-mtc) with separate ACME and distribution credentials.
- Allow [300 seconds for slow signing operations](certificates/HTTPS_CLIENT_AUTH.md#request-and-signature-deadlines) by default. Reconcile an interrupted mutation before taking further action.

- Set [per-provisioner policies](docs/signature-subjects.md) and validate local settings with `bigfoot-ca config check`. Select root and intermediate profiles independently on the supported standalone paths.
- Use [distinct TLS service credentials](docs/service-identities.md) for discovery, issuance, administration and ACME. A supplied renewal proof now selects its holder independently of the transport credential. A malformed proof fails closed.
- Request one or more leaf usages with `--expected-eku`. Manage existing ACME accounts and orders, choose identity challenges and recover signed or KEM orders from protected references.
- Inspect [revocation and CRL publication](docs/issuer-retirement.md) separately. Use offline PoP inspection for interrupted orders. The SDK no longer invokes retry callbacks for certificate or administrative mutations.
- Review the [administrative API changes](docs/HTTP_API_MIGRATION.md#administrative-credentials-and-mutations) and [retired issuer restrictions](docs/issuer-retirement.md) before switching services.

- Start a fresh authority with matching clients. The [new storage baseline](INSTALL.md#storage-and-client-compatibility) requires explicit initialization. There is no migration of 0.3.x stores or pending KEM orders.
- Select one signing CA and authorize subject profiles per provisioner. The [composite CA](docs/composite-signing-ca.md) supports 18 RFC 10073 profiles with both signatures required. Provider support varies. Linux amd64 packages use OpenSSL 3 for Brainpool.
- Enroll the three ML-KEM and twelve composite KEM profiles through one experimental [ACME PoP workflow](cli/docs/ml-kem.md). Preserve the account, order state and encrypted subject key for recovery.
- Enable [RA operations](docs/RA_OPERATIONS.md) on a dedicated classical deployment to observe issuance and revocation over mTLS after response loss. The journal uses bbolt, PostgreSQL or MySQL and requires an independent durable witness.
- Update [API clients](docs/HTTP_API_MIGRATION.md). The aliases `/re-sign`, `/sign-ssh` and `/ssh/get-hosts` have been removed.

## 0.3.1 — TLS client certificate interoperability

- Preserved cancellation and deadline errors when a generic ACME client finishes reading a JSON response, including a partial body ending at EOF.
- Corrected the signature algorithms advertised in TLS 1.3 certificate requests on the managed API and ACME listeners. A compatible client can present an ML-DSA-44, ML-DSA-65 or ML-DSA-87 chain when the active policy allows it.
- Enabled all three ML-DSA and twelve pure SLH-DSA schemes by default alongside classical schemes. SLH-DSA in TLS is experimental. HashSLH-DSA remains limited to other operations such as X.509 signing.
- Separated the settings for client and server handshake signatures, client certificate signatures, key exchange, cipher suites, protocol versions, client authentication and session tickets. The legacy strict ML-DSA-87 configuration remains supported.
- Corrected the TLS identity entries in both capability reports. The CLI's standard HTTPS client still cannot negotiate SLH-DSA handshake signatures.
- Hardened listener reload and identity renewal checks. Review the [listener settings](INSTALL.md#storage-and-client-compatibility) for configuration validation and outbound webhook authentication.

## 0.3.0 — first public distribution

The items below describe source capabilities and packaging configured in this repository. Availability depends on the selected build, authority profile, provider and durable schema. The [capability matrix](CAPABILITIES.md) records those conditions; inclusion here is not a claim of final-artifact qualification, universal interoperability or production certification.

### Cryptography and certificate management

- Added ML-DSA-44, ML-DSA-65 and ML-DSA-87 issuer and subject workflows, including local hierarchy, certificate, CSR and CRL operations where the selected profile permits them.
- Added the 12 SLH-DSA SHA2/SHAKE parameter sets in both Pure and Hash forms, for 24 X.509 signature profiles. Larger key, signature and certificate sizes have separate limits and storage checks.
- Added ML-KEM subject-key certificates and an experimental ACME proof-of-possession route. Subject-key support, issuer signature strength and TLS key exchange are separate properties.
- Added the selected composite ML-DSA/traditional X.509 profiles, with both signature components required. Added post-quantum JOSE and selected composite SSH host/user certificate workflows. Exact algorithm/provider availability remains profile-specific.
- Retained conventional RSA, ECDSA, Ed25519, X.509 issuance, lifecycle, SSH and command-line operations from the Smallstep foundation, subject to Bigfoot regression qualification.

### ACME, ARI and lifecycle

- Extended ACME order handling for advertised certificate profiles, ML-KEM proof of possession, SLH-DSA and MTC-specific flows. The conventional ACME route and default profile remain distinct from these extensions.
- Added durable account/order indexes, bounded processing and recovery states for the v3 order schema, and offline tools for index audit and selected reconciliation. Repairs require the authority to be offline and do not substitute for a verified backup.
- Preserved and extended renewal information (ARI), EAB and CAA-related flows where configured. Client and server behavior must be tested against the exact profile and build; source presence alone does not qualify a third-party ACME client.
- Added explicit refusals for incompatible issuer, account, authorization, order and stored-state combinations rather than silently selecting a weaker profile.

### Merkle Tree Certificates, TLS and SSH

- Added experimental standalone and landmark-relative Merkle Tree Certificate roles with log, mirror, cosignature, checkpoint, revocation and continuity components. Their draft specifications and operational trust boundaries remain experimental.
- Added hybrid TLS 1.3 key-establishment groups and TLS trust/recovery controls, subject to client negotiation, policy and the exact Go build. A hybrid group does not make an unrelated certificate chain post-quantum.
- Added selected composite SSH certificate and SSH proof-of-possession renewal/rekey paths while preserving conventional SSH certificate functions for supported clients.

### HSM, KMS and storage

- Added conditional PKCS#11 use for selected classical, ML-DSA, SLH-DSA and composite keys. Requested mechanisms, token attributes, module identity and key/certificate binding are checked; unsupported token operations are refused without implicit software fallback. SoftHSM validation covers only mechanisms it actually offers.
- Extended embedded bbolt/Badger and PostgreSQL/MySQL storage handling with authority roles, conditional writes, schema and value-capacity checks, separate SQL initialization identities, ACME v3/EAB markers and MTC domain/continuity identities. Existing SQL schemas are not silently migrated.
- Added offline `bigfoot-sql-init`, `bigfoot-acme-orders-v3-index`, `bigfoot-acme-slh-index`, `bigfoot-acme-external-reconcile` and `bigfoot-pop-repair` executables alongside the CA server in the configured Linux package.

### Security and operational recovery

- Added explicit role/profile binding, failure-closed provider selection, bounded parsing and storage reads, durable intent/result checks around external signing, and refusal of uncertain or mismatched recovery state in the applicable paths. These controls do not imply universal vulnerability absence.
- Documented that a stopped writer set and a consistent backup are operator prerequisites for offline repairs. Interrupted SQL initialization, certificate/key replacement, external signing and MTC continuity require state inspection before retry or restoration.
- Kept secrets out of package installation scripts; the server package creates a dedicated non-login service identity and private directories, installs an inactive systemd unit, uses journald, and leaves CA initialization and service activation to the operator. The approved release procedure adds an integrated OpenPGP `origin` signature to each DEB and a native OpenPGP signature to each RPM, then signs the final `SHA256SUMS` manifest as `SHA256SUMS.asc` on the dedicated signing VM. The package build configuration does not sign them.

### Packaging and compatibility with Smallstep

- Renamed the server and CLI to `bigfoot-ca` and `bigfoot`, with a separate Linux amd64 `bigfoot-ca` and `bigfoot-cli` DEB/RPM distribution configuration and SPDX SBOM generation. The packages do not create a CA, activate a service or migrate data. See [installation](INSTALL.md) and [package build](LINUX_PACKAGES.md).
- Changed default profile and environment-variable names as described in the [executable naming guide](BINARY_NAMES.md). Old `step-ca`/`step` invocations and `~/.step` or `/etc/step-ca` data are not automatically redirected or imported. Protocol identifiers retained for wire compatibility remain unchanged where documented.
- Retained upstream module changelogs as historical attribution; future Bigfoot public release entries belong in this file.

### Known limits and qualification

- MTC, ACME KEM proof of possession and other draft or project-specific extensions remain experimental. Their final specification, external interoperability and multi-component recovery are not inferred from local tests.
- SQL migration from pre-v3 roles, automatic Smallstep data migration, universal interrupted-operation replay and HSM key portability are not provided. Real PostgreSQL, MySQL and runtime-principal tests must be attributed separately; a test with an embedded store does not qualify SQL.
- The package configuration targets Linux amd64 with CGO and compiles other portable targets for build coverage. Installation, upgrade/removal, signatures, SBOMs and executable behavior require evidence from the exact integrated artifacts. The release record identifies that evidence and any remaining limitations; this changelog does not claim an independent attestation or deployment.
