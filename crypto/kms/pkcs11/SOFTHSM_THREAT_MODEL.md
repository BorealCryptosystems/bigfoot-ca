# SoftHSM qualification threat model, revision 3

Scope: real SoftHSM 2.6.1 token qualification of the PKCS #11 KMS and
classical X.509 CA initialization using token-backed keys. This model
extends the release qualification threat model for session setup and
explicit mechanism refusal. Method: STRIDE and OWASP input, secret, and
dependency controls. The normative mechanism source is [OASIS PKCS #11
v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/csd01/pkcs11-spec-v3.2-csd01.html).

Assets are the ephemeral PIN, token private keys, module identity, CA
certificates, signatures, CRLs, and qualification records. Actors are the
test operator, the application, crypto11, and SoftHSM. The trust boundary
crosses from Go through CGO and the module file into the token object
store. The module path, token label, PIN source, PKCS #11 object URIs, and
Cryptoki results are inputs to validate. Tests use no production key or
third-party HSM.

| Threat | Invariant and control | Negative evidence required |
| --- | --- | --- |
| Spoofed module or token | Verify the module file hash and select the token by its explicit label. Keep the file and parent directory operator controlled. | Wrong module hash and missing token fail before a key operation. |
| Secret or key disclosure | Generate the token and PIN only for the test run; request sensitive, non-extractable private keys; redact PINs from errors and logs. | Attribute inspection and log review; token files removed after the run. |
| Forged capability | A listed mechanism does not imply a supported parameter set or successful operation. Verify a fresh signature with the exported public key, and test decryption with the exact parameters. | OAEP SHA-256 refusal is recorded as refusal; no success or fallback is inferred. |
| Downgraded or software-backed operation | The requested algorithm and provider must be preserved; native errors fail closed. | Unsupported PQ profile and OAEP SHA-256 fail without a software result. |
| Stale or mismatched key | Bind object ID, label, certificate public key, and proof of possession on reopening. | Missing or changed object fails on reopening; altered message and mismatched certificate fail verification. |
| Session or resource exhaustion | Bound session use and clean close on all paths; isolate each test token. | Session close, absent token, restart, and concurrency outcomes are observed separately. |
| Classical CA silently uses a software key | Require a pinned module, absolute PIN source, distinct root and intermediate object URIs, and an actual PKCS #11 manager before creating either key, including direct PKI calls and PKCS #11 configuration metadata. | Missing manager, missing pinned KMS URI, duplicate key URI, inline PIN, wrong module pin, and absent token are refused. The resulting certificate keys match token objects. |
| Older Cryptoki module bypasses PQ version gate | Classical RSA/ECDSA inspection may use Cryptoki 2.40, but every PQ operation still requires Cryptoki 3.2 before mechanism access. | Classical SoftHSM CA succeeds; ML-DSA and SLH-DSA requests still refuse on the same module. |

SoftHSM reports Cryptoki 2.40 and is not a PKCS #11 v3.2 post-quantum
provider. Its mechanism list includes RSA OAEP, but the real 2.6.1 module
rejects OAEP SHA-256 parameters with `CKR_ARGUMENTS_BAD`. This is a
qualification limit, not permission to substitute OAEP SHA-1 or software
decryption. A listed mechanism and a unit double do not establish a CA
operation. Residual risks include native module compromise, token file
access, PIN copies in process memory, and untested production HSM behavior.

The existing PQ-only CA entry point cannot exercise a SoftHSM CA hierarchy.
Using a different token would violate the selected test provider. The chosen
change permits classical ECDSA CA keys through the existing pinned PKCS #11
manager and preserves the v3.2 gate for PQ operations. Runtime operation
requires CGO, a loadable module, access to the selected token and PIN source,
and a positive native-call supervision timeout. A token or module failure
blocks issuance; it does not select a software key. Concurrent native calls
remain subject to the existing capacity and busy controls.
