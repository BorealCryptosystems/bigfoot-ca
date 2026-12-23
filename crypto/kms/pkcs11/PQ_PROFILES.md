# Post-quantum PKCS #11 keys

`GetPublicKey`, `CreateKey` and `CreateSigner` reject a missing request before
accessing the token. A missing request does not select a default key or
software provider.
The KMS also rejects a nil or uninitialized manager before any public
operation; callers must construct it successfully with `New`.

The PKCS #11 KMS accepts Ed25519, ML-DSA-44, ML-DSA-65 and ML-DSA-87, and the
24 SLH-DSA profiles named by RFC 9909. This code uses the standard
PKCS #11 v3.2 key types, parameter sets and mechanisms. It requires a
module that advertises the requested key generation and signing
mechanisms. A module that lacks them causes the operation to fail.
PQ operations require an absolute `module-path`, a `module-sha256` pin
and a positive `sign-timeout` on the KMS URI. There is no implicit timeout.
The timeout supervises Cryptoki calls for generation, reopening and signing.
It begins after the module file is hashed; the file read is not covered by
this timeout. A second call on the same KMS backend fails while one is in
progress, without waiting in a local queue or being retried by this KMS.
Callers must handle this `busy` error according to their own operation and
idempotency rules. The file is hashed before first loading the module
and before each PQ session. The module must report Cryptoki version 3.2
or later, and its file size must not exceed 256 MiB. Keep the module
file and its parent directory under trusted operator write control.
File replacement between hash verification
and dynamic loading remains outside this process's guarantee.

Use a KMS URI that selects exactly one token. A key URI uses `id` and
`object` to identify an object. Both are required for all PQ operations. The
module path, token selection and PIN are configured on the KMS URI;
CA key URIs contain only one `id` and one `object` value. They do not
carry a PIN, token selector or query parameters. The KMS URI selects the
token. For example:

```text
KMS URI: pkcs11:module-path=/path/to/module.so;module-sha256=<64 hexadecimal digits>;token=ca-token;sign-timeout=30s?pin-source=/path/to/pin
Key URI: pkcs11:id=%01%02;object=issuer
```

On a module configured with `module-sha256`, classical RSA/ECDSA key
generation also requires `sign-timeout`, ID and label so it can reject
collisions with PQ objects. A classical KMS without a module pin retains
its existing URI contract.

For a classical X.509 CA, `ca init --x509-profile=classic --kms=pkcs11`
accepts distinct `--kms-root` and `--kms-intermediate` object URIs. An
omitted X.509 profile also selects the classical default. The persisted
KMS URI still requires an absolute module path, SHA-256 module pin,
absolute `pin-source`, token selector and positive `sign-timeout`; an
inline PIN is refused. On a Cryptoki 2.40 module, pinned classical
ECDSA operations use the same module hash, token identity, session,
mechanism and private-key attribute checks. Post-quantum operations
continue to require Cryptoki 3.2. The CA root and intermediate keys
remain token objects and must survive process restart. The module must
actually support the selected ECDSA mechanisms and attributes; a
mechanism advertised in its list alone is not proof of successful use.

SoftHSM 2.6.1 can exercise the classical ECDSA CA path but its
Cryptoki 2.40 interface cannot qualify the ML-DSA, SLH-DSA or
composite PKCS #11 paths. In the qualification environment, its RSA
OAEP SHA-256 request returns `CKR_ARGUMENTS_BAD`; the decrypter proof
continues to fail closed without a weaker fallback.

`CreateKeyRequest.SignatureProfile` selects an exact PQ profile. ML-DSA
may also be selected with the corresponding `SignatureAlgorithm`; the
two fields must agree if both are present. SLH-DSA requires an
unspecified `SignatureAlgorithm` and an explicit `SignatureProfile`.
`GetPublicKeyRequest` and `CreateSignerRequest` also require the exact
profile for PQ and Ed25519 objects. Ed25519 is selected with
`PureEd25519` and uses the RFC 8410 curve OID, not an Edwards curveName.
`CreateKey` returns that profile in its
`CreateSignerRequest`. The profile is part of the application key
identity: a SLH-DSA token parameter set alone does not distinguish the
pure and prehash signature modes.

For a classical CA role with an ML-DSA or SLH-DSA X.509 profile, initialize
the CA with a PKCS #11 key manager and explicit root and intermediate key
URIs. The selected token creates both CA signing keys. The same intermediate
signer serves certificate issuance and CRLs. The CLI accepts
`ca init --x509-profile=ML-DSA-44
--kms=pkcs11 --kms-uri=<module-and-token-URI> --kms-root=<key-URI>
--kms-intermediate=<key-URI>` (also ML-DSA-65/87 and the 24 RFC 9909
SLH-DSA profiles). A software root import is refused in this mode. An
initialization error after key creation can leave an object on the token;
inspect that state before retrying. The KMS URI is stored
in `ca.json`; it must contain an absolute `pin-source`, never `pin-value`.
At issuer startup, the effective PKCS #11 type derived from `kms.type` or
`kms.uri` must match the actual key manager for ML-DSA, SLH-DSA and composite
profiles. A contradictory URI or injected software manager is refused before
signing; it cannot become a software-key fallback.

The PKCS #11 initialization path supports the RFC 10073 profiles with
OID suffixes .39, .45 and .49. Check the token's mechanisms for each
profile separately. The [software implementation](../../composite/README.md)
recognizes all 18 RFC 10073 profiles without a hardware requirement.
For token-backed issuance, keep both components on the same token.
Supply `--kms-root` and `--kms-intermediate` for
the ML-DSA components and `--kms-root-traditional` and
`--kms-intermediate-traditional` for Ed25519, P-256 or P-384 as selected
by the composite profile. Each object URI must be
distinct. The CA writes versioned reference manifests at the usual root
and intermediate key paths; they contain no PIN or private key. At startup
it binds both objects to the issuer certificate and proves possession with
a composite signature. A missing token mechanism, changed object or
certificate mismatch stops issuance. For ECDSA components, the adapter
also reads the EC curve, public point and private key sensitivity,
extractability and provenance attributes at creation and reopening. A token
that cannot expose these attributes is refused. Fully software composite
mode remains available.
At startup, an SLH-DSA issuer checks its configured root path and verifies
that the intermediate signer matches its certificate. A client CSR may
contain an SLH-DSA or Go-supported classical key. In a separate MTC CA role,
`mtc.signingKey` may be a PKCS #11 URI for an ML-DSA-44 cosigner; the
configured MTC CA public key remains the trust anchor.
The separate `mtc-service` mirror accepts a full PKCS #11 URI in
`mirrorSigningKey`, containing token, object, absolute module path,
`module-sha256`, `pin-source` and `sign-timeout`. It refuses `pin-value` in that
configuration. The mirror keeps the manager open while serving and
closes it after the replica stops. Its existing encrypted PKCS#8 file
path remains supported.

New private keys are token objects requested as sensitive and
non-extractable. The KMS checks their attributes and verifies a fresh
challenge signature against the public key before returning them. It
never falls back to a software key when the token refuses an operation.
Signing receives a complete message and a profile-specific option:
`crypto.Hash(0)` or `*mldsa.Options{}` for ML-DSA, or
`slhdsa.SigningOptions` (value or pointer) with the exact
profile for SLH-DSA. Messages over 1 MiB are refused before entering
the module. Errors returned to callers omit the PIN and key URI.

The PKCS #11 call `C_Sign` is synchronous. A timed out call returns an
application error and quarantines that module for the process lifetime:
reload and new KMS instances with a pinned or absolute module path refuse it;
the pin also blocks a copied module with the same digest. New PQ operations
are refused after quarantine is published; an operation already in progress
may continue. `Close` of a manager for the same module waits for an active
native PQ operation to return or enter quarantine. After a normal return it
releases its context. After quarantine it reports that the process must be
restarted and retains the context and PIN reference until process exit. A new
PQ operation attempted during another manager's `Close` is refused with a
distinct module-closure error; it is not retried automatically. This refusal
can persist if `Close` does not return. The native call continues until the
module returns. A global limit of four in-flight
native PQ calls includes timed out calls until they return; once full,
further PQ calls fail. If a native result and the deadline become ready at
the same instant, the supervisor may choose the timeout and conservatively
quarantine a module whose operation has already returned. A timeout therefore
does not interrupt the C call,
release its HSM resources or bound process shutdown. A quarantined manager
retains its `crypto11` handle and PIN reference until process exit rather
than finalizing a module that may still be in use. Isolate or restart
the process under operator control after quarantine. This PQ gate does not
stop classical `crypto11` operations on an already open manager. An absolute
module path is resolved before loading, including for a classical manager.
A relative, unpinned classical module name cannot be matched to a pinned
manager's active call or to a quarantined file before dynamic loading. Its
closure may therefore affect that active call. Operators
must stop the process rather than continue using that module. Deployment requirements
for a hard signing deadline need process isolation or an independently
demonstrated module guarantee. The code has unit tests
for profile mapping, option refusals, key representation and local
signature verification. Cryptoki boundary unit tests exercise ML-DSA-44,
ML-DSA-65/87 and SLH-DSA pure/prehash, including selected negative
branches; these tests do not represent a real module. This implementation
has not been qualified against a real
PKCS #11 v3.2 module.
