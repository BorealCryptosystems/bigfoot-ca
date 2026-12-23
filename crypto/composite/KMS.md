# Composite signing through a Bigfoot CA key manager

`EnrollKMSPublicKey` reads the public keys of two existing component keys from
one `kms/apiv1.KeyManager`. It returns their RFC 10073 composite SPKI in DER.
It does not create keys or sign. An administrator must establish the keys'
origin and bind this SPKI to the intended issuer certificate. RFC 10073
requires fresh component keys reserved for a single composite key; this API
cannot attest that a provider generated or reserved them that way.

`OpenKMSSigner` opens the same two references through that manager and requires
the complete expected SPKI. It refuses missing or duplicate references, wrong
key types or curves, and a different SPKI. The `KMSKeyReference.Password`
slices are borrowed for the opening calls and are not retained by the returned
signer. An absent or empty password uses a non-interactive prompter; an
encrypted key then fails rather than opening an implicit prompt. The caller
owns the manager and must keep it open for the signer's lifetime.
Call `KMSSigner.Close()` before closing that manager. It waits for in-flight
signatures and releases component handles implementing `io.Closer` in reverse
order. A failed open and public enrollment release all such handles acquired
by that attempt. Shared sessions belong to the manager. A provider that
returns closable handles must give the attempt exclusive ownership of them.
The synchronous Go signer interface has no cancellation contract. Configure
finite operation and session limits with the provider before admitting a
deployment. A blocked device call cannot be cancelled by closing the pair.
The CA requires a positive `sign-timeout` on a PKCS #11 URI. The PQ backend
quarantines a timed-out module. At startup the CA additionally rejects a
completed pair proof at or beyond this duration, including time spent on the
traditional operation. The driver must bound synchronous native calls.
An issuing CA and a CRL-only CA use distinct proof domains.

For a composite CA issuer configured with PKCS #11, `kms.type` may be omitted
when `kms.uri` identifies `pkcs11`; the CA determines the effective provider
from the URI. It refuses a conflicting explicit type and requires the actual
manager to be PKCS #11. Such a configuration always opens the bounded token
manifest and never the local encrypted composite key. Both referenced
components must be on that token; a token error stops issuance without a
software fallback. Fully software composite issuance remains a separate
configuration.
An opening failure reports `ErrKMSMLDSAOpen` or
`ErrKMSTraditionalOpen` without repeating a provider error or key reference;
an invalid component public key reports `ErrKey`.

The signer supports profiles `.39`, `.45`, and `.49`. It sends the RFC 10073
representative to both component signers, with the fixed ML-DSA context for
the selected profile. It verifies the component signatures against the public
keys captured at opening and returns only a complete valid composite
signature. A provider error, incorrect key, or invalid signature returns an
error with no signature. The certificate, CSR, and CRL methods use the same
DER builders as local composite keys. `DERLimits` bounds the relevant encoded
object; a limit violation returns an error.

The two encrypted files used with `softkms` in the tests are only a test of
the manager interface; they are not a supported local product mode. The local
product mode uses one encrypted composite PKCS#8 file. For the `softkms` test
bench, a reference of `-` would read standard input and can block; test
fixtures use ordinary file paths. A product configuration must reject
unqualified KMS providers before enabling composite issuance.

The manager may make network or hardware calls according to its existing
configuration. This API does not select, qualify, create, close, retry, or
rotate a provider. A caller must establish that its provider supports the
required ML-DSA operation and context before enabling issuance. The supported
build requires Go 1.27.5 or a newer qualified toolchain.
