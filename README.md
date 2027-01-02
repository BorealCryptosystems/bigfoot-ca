# Bigfoot CA

**A post-quantum certificate authority built for evolving cryptographic standards.**

Bigfoot CA is an open-source certificate authority that extends the established capabilities of Smallstep with post-quantum cryptography, composite signatures, emerging cryptographic protocols and new trust architectures.

Originally forked from Smallstep, Bigfoot CA retains its conventional CA, certificate lifecycle management, ACME, SSH and command-line capabilities while expanding the cryptographic foundations of those services. It provides a certificate authority (`bigfoot-ca`), a command-line interface (`bigfoot`) and reusable Go cryptographic libraries.

The project follows the evolution of IETF and NIST specifications, implementing published standards alongside emerging specifications and progressively qualifying individual capabilities as standardization, interoperability and security assurance mature. Its scope includes fully post-quantum X.509 hierarchies, post-quantum JOSE, composite X.509 and SSH certificates, ML-KEM certificate issuance and Merkle Tree Certificates (MTCs).

The [executable naming guide](BINARY_NAMES.md) lists the build targets and
command migration for this fork. The [Bigfoot OID registry](docs/oid-registry.md)
is the normative reference for Boreal Cryptosystems assignments under the
Bigfoot subtree.

## Project status and maturity

Bigfoot CA 0.4.0 targets Linux amd64 with CGO and seven additional Linux
architectures through [portable archives](INSTALL.md#portable-linux-archives).
Check the signed release record before deploying a build.

This version establishes a new storage and client compatibility baseline. Start with a [fresh authority](INSTALL.md#storage-and-client-compatibility).

Maturity is assessed individually for each capability. Published standards, emerging specifications and project-specific protocol extensions are explicitly distinguished. A published standard does not, by itself, establish the production readiness of its implementation. Similarly, inherited functionality remains subject to regression testing in Bigfoot CA.

Features based on Internet-Drafts or otherwise identified as experimental are intended for evaluation, interoperability testing and non-production use. Their specification revisions, known deviations, operational restrictions and qualification status are documented. This project makes no blanket claim of production readiness or independent security certification.

The [capability matrix](CAPABILITIES.md) is the authoritative reference for the capabilities actually available in each build, including supported operations, protocols, key providers, qualification status and reasons for refusal.

## Bigfoot CA 0.4.0 capabilities

Check the capability matrix for the exact binary, provider and operation.

| Domain | Profiles | Scope |
| --- | --- | --- |
| Classical X.509 | RSA, ECDSA and Ed25519, according to configuration | Conventional certificate issuance and lifecycle management retained for classical clients. |
| ML-DSA X.509 | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Fully post-quantum root and intermediate CAs, end-entity certificates, CSRs, CRLs and local CA lifecycle operations. |
| Composite X.509 | 18 [RFC 10073](https://www.rfc-editor.org/info/rfc10073) profiles | Both signatures are required. See [signing CAs](docs/composite-signing-ca.md) and [subject policies](docs/signature-subjects.md) and the software build requirements. |
| SLH-DSA in X.509 | 12 pure SLH-DSA and 12 HashSLH-DSA (pre-hash) profiles | Bigfoot uses the [RFC 9909](https://www.rfc-editor.org/info/rfc9909) algorithm identifiers for certificates, CSRs and CRLs. |
| Post-quantum signatures in TLS 1.3 | 3 ML-DSA schemes and 12 pure SLH-DSA schemes | [API and ACME listeners](#tls-13). SLH-DSA in TLS is experimental. HashSLH-DSA is excluded. |
| KEM certificates | Three [RFC 9935](https://www.rfc-editor.org/info/rfc9935) ML-KEM profiles and [12 composite KEM profiles](docs/composite-profiles.md) | Experimental ACME PoP-01 enrollment. The subject and issuer profiles are selected independently. |
| Composite SSH certificates | `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` | Host and user certificates for compatible SSH clients; SSHPOP renewal and rekeying of host certificates. |
| Hybrid TLS 1.3 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | Hybrid key establishment when the client and server successfully negotiate a common supported group. |
| Merkle Tree Certificates (experimental) | Standalone and landmark-relative | Merkle log-based issuance, cosignatures, proof distribution, revocation and independent validation. |

A post-quantum subject key, a certificate chain signed with a post-quantum algorithm, a post-quantum ACME account and a hybrid TLS key exchange are four distinct capabilities. Support for one does not imply support for the others.

Each CA instance has an explicitly configured issuer profile. Classical, ML-DSA, composite and SLH-DSA authorities can coexist with separate configurations and trust chains. Incompatible requests are rejected without implicit fallback to another signature algorithm. Both components of a composite signature are required. A post-quantum subject key certified by a classical issuer does not make the resulting chain post-quantum signed.

### SLH-DSA parameter sets

Bigfoot CA supports **12 SLH-DSA parameter sets**. Each family has three
security levels (128, 192 and 256) and two variants per level. The `s`
variant favors smaller signatures and the `f` variant favors faster signing.

| Hash family | Parameter sets |
| --- | --- |
| SHA2 | SHA2-128s, SHA2-128f, SHA2-192s, SHA2-192f, SHA2-256s, SHA2-256f |
| SHAKE | SHAKE-128s, SHAKE-128f, SHAKE-192s, SHAKE-192f, SHAKE-256s, SHAKE-256f |

For X.509, each parameter set has two signing modes, giving
[24 distinct X.509 profiles](cli/docs/slh-dsa.md). For example,
`SLH-DSA-SHA2-128s` signs the message directly and
`HashSLH-DSA-SHA2-128s` signs a pre-hashed message. Only the pure mode
is available for [TLS 1.3 signatures](#tls-13).

The issuer's signing profile and the subject's key profile are separate.
Where the issuance workflow permits it, a classical or ML-DSA authority
can issue a certificate containing an SLH-DSA subject key.

### Certificate groups and cryptographic agility

A prepared X.509 issuer registry can issue different certificates for one
authenticated principal into different groups. Keep a classical service on
one issuer while another group changes its signing generation or holder key.
An approved schedule can permit renewal with the original key or require
a rekey. Revocation follows the original certificate and its CRL scope.

Start with [population administration](docs/population-administration.md),
[validated examples](docs/population-scenarios.md) and
[exposure filters](docs/population-filters.md). Experimental MTC logs and
SSH certificates have separate lifecycles.

## Standards and protocol maturity

| Technology | Reference | Specification status |
| --- | --- | --- |
| ML-KEM | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | Published standard |
| ML-DSA | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | Published standard |
| SLH-DSA | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | Published standard |
| Composite ML-DSA in X.509 | [RFC 10073](https://www.rfc-editor.org/info/rfc10073) | Published RFC |
| SLH-DSA in X.509 | [RFC 9909](https://www.rfc-editor.org/info/rfc9909) | Published RFC |
| ML-KEM in X.509 | [RFC 9935](https://www.rfc-editor.org/info/rfc9935) | Published RFC |
| ML-DSA in JOSE | [RFC 9964](https://www.rfc-editor.org/info/rfc9964) | Published RFC |
| Conventional ACME and EAB | [RFC 8555](https://www.rfc-editor.org/info/rfc8555) | Published RFC |
| ACME Renewal Information | [RFC 9773](https://www.rfc-editor.org/info/rfc9773) | Published RFC |
| DNS CAA | [RFC 8659](https://www.rfc-editor.org/info/rfc8659) | Published RFC |
| ACME certificate profiles | [draft-ietf-acme-profiles-03](https://datatracker.ietf.org/doc/html/draft-ietf-acme-profiles-03) | Internet-Draft; client support is subject to server advertisement and policy |
| ACME proof of possession for KEM keys | [draft-ietf-acme-pop-01](https://datatracker.ietf.org/doc/html/draft-ietf-acme-pop-01) | Internet-Draft; experimental implementation with documented deviations |
| Merkle Tree Certificates | [draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09) | Internet-Draft; experimental implementation |
| MTC log and mirror distribution | C2SP specifications | Community specifications; experimental integration |
| Composite and SLH-DSA application proofs | Bigfoot CA, where private identifiers or formats are used | Project-specific protocol extensions |

This table describes the status of the specifications, not the assurance level of the corresponding implementations. Draft revisions are tracked explicitly; changes in normative requirements, formats or protocol behaviour require differential analysis and renewed qualification. Experimental formats may change between releases.

## JOSE, JWK and ACME accounts

Bigfoot CA extends JOSE and the authentication mechanisms used by its CA workflows to support post-quantum and composite cryptography.

| Feature | Scope |
| --- | --- |
| ML-DSA JWK, JWS and JWT | Key generation, parsing, signing and verification using ML-DSA-44, ML-DSA-65 and ML-DSA-87 under RFC 9964. ML-DSA JWKs use the `AKP` key type. |
| ACME accounts | Classical ES256 or ML-DSA account signatures. The account algorithm is independent of the CSR and issuer algorithms. Account key rotation uses `keyChange` on qualified stores. |
| Composite X.509 proofs | JWS signed with the previous composite key to authorize `renew` and `rekey`, bound to the certificate, operation and, for rekeying, the new CSR. Five [proof identifiers](docs/composite-signing-ca.md) follow the JOSE composite signatures draft. The other thirteen are private to Bigfoot CA. |
| SLH-DSA proofs | Versioned application-layer proofs for compatible X.509 and administrative operations, binding the signature, certificate chain, CA identity, provisioner, route and request. Each [SLH-DSA profile](cli/docs/slh-dsa.md) has a corresponding JWS proof identifier. Bigfoot defines 22 of these identifiers privately. |
| Composite SSHPOP | Private JWS proof bound to the SSH certificate and both components of its subject key. |

For example, the CLI exposes `bigfoot crypto jwk create`, `bigfoot crypto jws sign` and `bigfoot crypto jwt sign` for ML-DSA:

```sh
bigfoot crypto jwk create mldsa.pub.json mldsa.json --alg ML-DSA-44
```

The composite and SLH-DSA proofs serve specific CA operations and do not constitute general-purpose JOSE support for those algorithms. Composite JOSE ACME accounts and ACME revocation authenticated with a composite certificate's subject key are not advertised. ML-DSA JWS/JWT support does not imply COSE support or post-quantum JWE encryption. ML-DSA is a signature algorithm, not a JWE encryption key.

## Certificate lifecycle and protocols

Use the [service identity guide](docs/service-identities.md) to bootstrap mTLS,
separate transport credentials from issuance credentials, select certificate
usages and recover an existing ACME order. The [configuration guide](docs/signature-subjects.md)
includes [classical](docs/examples/classic-policy.json) and
[mixed](docs/examples/mixed-policy.json) policies. Inspect the local configuration
with `bigfoot-ca config check --json ca.json` before activation.
For an interrupted operation, consult the [local PoP diagnostic](docs/local-authority-store.md#inspect-offline-acme-proof-of-possession-state),
[revocation and CRL procedure](docs/issuer-retirement.md) or [RA receipts](docs/RA_OPERATIONS.md)
for the relevant authority and issuer.

### X.509 and command-line workflows

`bigfoot ca init --x509-profile=<profile>` initializes a local hierarchy with the requested issuer profile. The CLI supports key and CSR creation, certificate issuance, signing, inspection, chain and revocation verification, renewal, rekeying and revocation according to the selected profile and protocol.

The issuer profile is stored in `authority.x509Profile` in `ca.json`. The CLI's `--profile` option selects a CLI context, not an X.509 algorithm. For an already prepared issuer registry, use the explicit `issuers` / `issuerBindings` selection and the [issuer service startup procedure](docs/issuer-service.md).

See the [ML-DSA documentation](CAPABILITIES.md#ml-dsa-command-line-workflows), [composite X.509 commands](cli/docs/composite.md), [SLH-DSA commands](cli/docs/slh-dsa.md) and [ML-KEM ACME workflow](cli/docs/ml-kem.md) for exact profile names, options and operation-specific restrictions.

Certificate inspection distinguishes subject public-key algorithms from certificate signature algorithms. Parsing or inspecting a certificate does not establish trust: chain verification must start from a selected trust anchor. Revocation verification additionally requires a configured CRL check for the workflow described here.

### ACME and ML-KEM proof of possession

A local CA can accept ML-DSA and composite CSRs authenticated by classical or ML-DSA ACME accounts. Challenge validation, account authorization, CSR verification and certificate chain delivery remain separate operations. ACME renewal uses a new order, and composite certificate revocation uses the authorized account key.

The conventional ACME server retains account, authorization, challenge,
order, issuance, renewal and revocation paths. The CA also has ACME Renewal
Information (ARI), CAA policy checks and external account binding (EAB)
controls. These paths require the relevant provisioner, storage and policy
configuration; their presence in source does not qualify every database or
external client.

For SLH-DSA through ACME, the default policy requires the exact SLH-DSA
issuer profile, including the signing mode. A provisioner's
`signaturePolicy.allowedProfiles` replaces the defaults and can authorize
[different subject profiles](docs/signature-subjects.md). Use a separate
ES256 or ML-DSA account key. See [account and order storage](certificates/ACME_ACCOUNT_ORDERS.md).

Use a fresh database and follow the [KEM configuration and recovery guide](cli/docs/ml-kem.md).
Each composite family has two Brainpool profiles. The Linux amd64 packages
include support through OpenSSL 3 (`libcrypto.so.3`). No hardware provider is required.

An ML-KEM key cannot sign an ordinary CSR. Consequently, ML-KEM certificate issuance is restricted to the experimental ACME PoP-01 workflow, including its proof-of-possession checks. Other issuance paths reject ML-KEM keys. Bigfoot CA does not claim literal conformance to ACME PoP-01; deviations are documented as part of its qualification.

ML-KEM certificate subject keys are distinct from the ephemeral ML-KEM components used in hybrid TLS key establishment.

### SSH

The SSH CA retains classical certificates and extends issuance to the two composite profiles listed above. Host certificates can be renewed and rekeyed using SSHPOP within the same profile. User certificates do not use this SSHPOP renewal workflow.

Compatible OpenSSH clients and servers must support and permit the relevant certificate signature algorithm and key profile. Trusting the CA key alone is insufficient when the SSH implementation or its configuration rejects the algorithm.

### TLS 1.3

In Bigfoot CA 0.4.0, the managed API and ACME listeners enable
**15 post-quantum signature schemes** by default alongside classical schemes.
These are ML-DSA-44, ML-DSA-65, ML-DSA-87 and the 12 pure SLH-DSA schemes.
SLH-DSA in TLS is experimental. The CLI's standard HTTPS client cannot
negotiate SLH-DSA handshake signatures.

The configured keys, trust paths, peer support and runtime policy
determine which handshakes can succeed. Configure key agreement,
cipher suites, server and client handshake signatures, client certificate
signatures, client authentication and tickets independently in
[the listener policy](certificates/HTTPS_CLIENT_AUTH.md#independent-tls-13-settings).
Review the [listener configuration](INSTALL.md#storage-and-client-compatibility) before enabling client authentication.

For example, a CA can issue composite X.509 certificates while presenting a classical HTTPS service identity. That deployment is not a composite TLS peer. Hybrid TLS support requires successful negotiation of a supported common group and does not imply post-quantum authentication of the TLS endpoint.

The TLS fork exposes `tlskex`, `tlsauth`, `tlsmlkem`, `tlssecpmlkem` and
`tlsdemote256ecc` controls in Go 1.27.5 builds. Their effects on offers,
authentication policy and session resumption are described in the
[TLS policy guide](crypto/mtctls/README.md). Client certificate authentication
is a separate TLS policy decision. Bigfoot CA has mTLS certificate renewal,
rekey and revocation paths for compatible provisioners; the issuing CA,
client trust roots, certificate profile and revocation state must all be
configured and checked. See the [HTTPS client authentication guide](certificates/HTTPS_CLIENT_AUTH.md).

## Merkle Tree Certificates (experimental)

MTCs are experimental in Bigfoot CA 0.4.0. They introduce a distinct trust architecture in which certificate issuance relies on a Merkle log and authenticated proofs rather than exclusively on direct X.509 signatures for individual certificates.

The MTC implementation follows the pinned MTC-09 Internet-Draft. It includes
standalone and landmark-relative certificate paths, a SHA-256 Merkle engine,
inclusion and consistency proofs, checkpoint and cosignature management,
proof distribution, revocation and independent validation. Activation
requires separately configured log, guard, mirror, signer and trust state;
the [MTC operations guide](certificates/mtc/README.md) describes the
deployment and recovery boundaries.

An optional [landmark distribution endpoint](certificates/mtc/ldp/README.md) serves direct consistency proofs from a published checkpoint. It uses an explicitly configured experimental extension OID and a marked proposal to amend the separate LDP -00 wire format; it does not change MTC -09.

The validator checks Merkle proofs, required cosignatures, applicable landmarks and its configured trust policy. Revoked index ranges complement certificate-level revocation. The reference design uses an independent mirror to support journal consistency and entry availability for authorized monitors; the actual guarantees depend on the qualified deployment and trust policy.

Journal continuity across interruptions, restarts and restores is a security requirement. The log, cosigner state and independent continuity mechanisms must be operated within their documented trust and restoration boundaries. No unconditional rollback-detection or availability guarantee is claimed.

A client that cannot validate MTC proofs is not an MTC-compatible client. ACME issuance and TLS interoperability for either MTC form are advertised only for clients and operations demonstrated in the capability matrix. The MTC feature remains experimental while its underlying specifications and implementation mature.

## Getting started

For a new standalone CA on Bigfoot CA 0.4.0, use matching `bigfoot-ca` and `bigfoot` executables and check their capabilities. This example selects static administration and a fresh local ML-DSA-44 authority. The 0.4.0 storage baseline cannot reuse a 0.3.1 database.

```sh
bigfoot capabilities
bigfoot ca init --x509-profile=ML-DSA-44
```

Review the generated `ca.json` before starting the server. On 32-bit MIPS
with Badger v2, [set `db.badgerFileLoadingMode` to `FileIO`](INSTALL.md#mips-32-bit-with-badger-v2)
first. For the initial start of this new local CA, run

```sh
bigfoot-ca "$(bigfoot path)/config/ca.json" --initialize-local-store
```

Omit `--initialize-local-store` on every subsequent start. Never use it to replace lost state. With remote administration enabled at `ca init`, the local database is already initialized. See [local authority storage](docs/local-authority-store.md).

In a separate terminal, using the trust context of that CA:

```sh
bigfoot ca certificate leaf.example.internal leaf.crt leaf.key --kty=ML-DSA-44
bigfoot certificate verify --roots="$(bigfoot path)/certs/root_ca.crt" leaf.crt
```

The provisioner must authorize the request. Private key files and passwords are the operator's responsibility and must be kept in protected locations.

For composite certificates, the HTTPS service trust roots and issuing hierarchy trust roots are distinct. The `--root` and `--ca-root` options address these separate trust decisions.

### Discovering available capabilities

```sh
bigfoot capabilities
bigfoot-ca capabilities
```

Both executables expose their capabilities in JSON. The [capability matrix](CAPABILITIES.md) describes availability by build, algorithm, operation, protocol and key provider, as well as qualification status and refusal reasons. This prevents the theoretical capabilities of the source tree from being confused with the capabilities of a particular executable or deployment.

## Installation and building

The 0.4.0 build comprises the `bigfoot-ca` server and the `bigfoot` CLI. Select matching release versions and platform builds, and check their advertised capabilities before configuring a profile.

| Linux distribution | Architectures | Capabilities |
| --- | --- | --- |
| DEB, RPM and archives with CGO | amd64 | OpenSSL 3 Brainpool profiles and conditional PKCS #11 support |
| [Portable archives](INSTALL.md#portable-linux-archives) without CGO | 386, ARMv6, ARMv7, ARM64, MIPS, MIPS64, PPC64LE | Software keys without the four Brainpool profiles, PKCS #11 or the YubiKey KMS |

On **32-bit MIPS**, set [`db.badgerFileLoadingMode` to `FileIO`](INSTALL.md#mips-32-bit-with-badger-v2)
before starting a new Badger v2 authority. The portable ML-DSA-44 issuance
and restart scenario ran natively for 386 and under QEMU for the other six targets.

The release-specific qualification record and signed manifest identify which
artifacts have been admitted. Windows remains a compatibility test target.
The Linux amd64 server package creates a dedicated non-login identity and
private directories, and installs an inactive systemd unit and a secret-free
configuration example. Operators
must initialize their CA and secrets and start the service explicitly; API
and ACME listeners, storage and logs are covered in the installation guide.

See [installation](INSTALL.md) and the [Bigfoot CA changelog](CHANGELOG.md)
before selecting a build.

Go 1.27.5 is the minimum toolchain for the four modules and the reference toolchain for the integrated build.

The repository contains four Go modules:

| Module | Responsibility |
| --- | --- |
| [`certificates/`](certificates/) | CA, API, provisioners, ACME, SSH and storage. |
| [`cli/`](cli/) | User and operator commands. |
| [`crypto/`](crypto/) | Keys, JOSE, cryptographic formats and validation. |
| [`cli-utils/`](cli-utils/) | Shared command-line utilities. |

Module import paths use `github.com/BorealCryptosystems/bigfoot-ca/{crypto,cli-utils,certificates,cli}` and differ from the original Smallstep modules. The `go.work` file supports local development across all four modules. Dependencies for released binaries are resolved and verified outside that workspace.

The CA supports embedded bbolt and Badger stores and configured PostgreSQL
or MySQL paths; availability and recovery guarantees differ by workflow and
backend. [SQL storage](certificates/SQL.md), [ACME order recovery](certificates/ACME_ACCOUNT_ORDERS.md)
and [MTC continuity](certificates/mtc/README.md) describe the relevant
boundaries. PKCS #11 requires a CGO-enabled build and an explicitly selected
token and mechanism; [provider restrictions](crypto/kms/pkcs11/PQ_PROFILES.md)
apply. None of these settings is inferred from the binary name.

See [HTTP API migration](docs/HTTP_API_MIGRATION.md) for the removed aliases
and [RA operations](docs/RA_OPERATIONS.md) for the opt-in registration
authority API, its storage requirements and recovery procedure.

Related projects maintained separately are [Boreal Chromium](https://github.com/BorealCryptosystems/boreal-chromium),
[Boreal ACME](https://github.com/BorealCryptosystems/boreal-acme), and
[mtc-https](https://github.com/BorealCryptosystems/mtc-https). They are not
components of the Bigfoot CA packages.

## Security and operation

- **Explicit profiles and no silent fallback.** Issuer profiles, chains, algorithms and provisioner permissions are verified before signing. Partial composite signatures and implicit fallback to alternative algorithms are rejected.
- **Private key management.** Local ML-DSA, composite and SLH-DSA issuer private keys are stored in encrypted files. Bigfoot CA does not provide an integrated protected key vault. External KMS and HSM support is qualified separately for each algorithm and operation; a generic signer interface does not establish provider compatibility. Non-exportability policies must be respected.
- **Software key material.** Private keys used by software cryptographic engines may be present in process memory. Memory cleanup is best effort and does not guarantee complete zeroization of Go runtime or library copies, swap or crash dumps.
- **Sensitive proofs and logs.** Provisioner tokens and application proofs may contain secrets. Ordinary HTTP log formats omit raw one-time tokens (OTTs). Audit formats that include them require restricted access and appropriate retention; their use is discouraged unless explicitly required.
- **Resource limits.** Post-quantum keys, CSRs, certificates, chains, JWS objects and MTC proofs may be substantially larger than classical equivalents. Request, transport and validation limits are documented in the [capability matrix](CAPABILITIES.md).
- **Renewal and rekey recovery.** A failure or interruption may leave certificate and key files inconsistent. Stop affected consumers, verify the pair and restore a consistent backup or reissue the certificate before resuming operation.
- **MTC continuity.** Merkle log entries, checkpoints, cosignatures and trusted data must remain consistent after restart or restoration. MTC-specific recovery controls do not extend recovery guarantees to other CA workflows.

Qualification of a cryptographic algorithm or successful interoperability tests do not establish FIPS 140-3 certification, complete resistance to side-channel attacks or independent security assurance for the entire product.

## Validation and interoperability

Bigfoot CA qualifies capabilities by algorithm, operation, protocol, provider, build and version. Generating a key or verifying a signature locally does not establish successful CA issuance, lifecycle management or interoperability with a third-party client.

Release qualification records associate the exact distributed build with applicable conformance tests, negative tests, end-to-end workflows, independent tools exercised and known limitations. Tests not performed are not treated as successful. Performance measurements apply to the workloads and environments tested; microbenchmarks do not establish production performance guarantees.

Version 1.0 is intended to include a dated self-assessment against the cumulative criteria for levels 1 and 2 of the [PQC Maturity Model 1.1.0](https://pkic.org/wg/pqc/pqcmm/levels/2-foundational/), scoped to the delivered configurations. This is neither an independent PQCMM review nor a certification, and does not assign a maturity level to an organization deploying Bigfoot CA.

## Evolution of the project

Bigfoot CA is designed to evolve alongside post-quantum standardization. The project implements emerging specifications before the entire ecosystem reaches maturity, while keeping their experimental status and compatibility constraints explicit.

As standards and protocols mature, individual capabilities will be reassessed against the published specifications, qualified through interoperability and security testing, and progressively promoted to stable status where justified. The existing CA functionality remains part of the project's scope throughout this evolution.

The objective is a mature post-quantum certificate authority built on open standards, explicit cryptographic choices and verifiable implementations, without prematurely freezing emerging protocols or overstating their current level of assurance.

## License and attribution

Bigfoot CA is derived from [Smallstep](https://github.com/smallstep). The original licenses and attributions are retained in [certificates](certificates/LICENSE), [cli](cli/LICENSE), [crypto](crypto/LICENSE) and [cli-utils](cli-utils/LICENSE).

Bigfoot-authored root-level content uses [Apache-2.0](LICENSE); incorporated
third-party material retains its own licenses and notices.

Code adapted from `trailofbits/go-slh-dsa` in `crypto/internal/slhcore` retains its [BSD-3-Clause license](crypto/internal/slhcore/LICENSE) and associated notices.

The Helm chart adapts [smallstep/helm-charts](https://github.com/smallstep/helm-charts)
at revision `267870d6738bdf2886bd20189a27130a31e10441`; its upstream
[license](charts/bigfoot-ca/LICENSE.upstream) is retained.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contributions,
[CONTRIBUTORS.md](CONTRIBUTORS.md) for attribution and
[SECURITY.md](SECURITY.md) for private vulnerability reports.
