# SLH-DSA primitives and RFC 9909 key formats

This package exposes the 12 FIPS 205 parameter sets in both Pure and
HashSLH-DSA modes. A `Profile` contains the parameter set, mode, and RFC 9909
OID. `Profiles` lists all 24 values; `ProfileFor` and `ProfileByOID` reject
unknown values. Key generation and parsing bind the profile to the key.

`ProfileFor` accepts the package's 12 `ParameterSet` constants, so callers do
not need to import the primitive library. `GenerateKey(random, profile)`
returns a private key. `MarshalPKCS8` and
`ParsePKCS8` encode and decode a version 0 PKCS#8 private key with the raw
FIPS 205 bytes. `MarshalSPKI` and `ParseSPKI` encode and decode the raw public
key in an X.509 BIT STRING. AlgorithmIdentifier parameters are absent. The
parsers require canonical DER, exact key lengths, and no trailing bytes;
private-key parsing also checks consistency with its encoded public component.
The DER returned by `MarshalPKCS8` contains a secret; callers own its storage
and lifecycle.

`PrivateKey.SignMessage(random, message)` signs the **complete** message with
an empty FIPS 205 context. Hash profiles select the RFC 9909 prehash internally
(SHA-256, SHA-512, SHAKE128/256-bit, or SHAKE256/512-bit). The
`crypto.Signer.Sign` method requires `SigningOptions{Profile: key.Profile()}`
(a value or pointer)
and rejects generic options, including `crypto.Hash(0)`; the input is still the
complete message. `Verify(public, profile, message, signature)` checks the
bound profile and exact signature length before calling the FIPS 205 verifier.
An error means verification failed. The largest signature is 49,856 bytes.
`PublicKey.Bytes` returns independent raw public-key bytes, and the `Equal`
methods compare both key material and profile.

The DER parsers cap their input at 256 bytes for SPKI and 512 bytes for PKCS#8.
Those values exceed the largest canonical RFC 9909 key objects while preventing
unbounded ASN.1 parsing. `SignMessage` and `Verify` accept the message in
memory; their caller must enforce any application-specific message-size limit.
Parsing a private key reconstructs its public root from the encoded key seeds
and rejects a mismatch before returning the key. This computation adds CPU
cost. Go cannot guarantee erasure of transient secret buffers.

The primitive is supplied by the locally adapted Trail of Bits
`go-slh-dsa` source (BSD-3-Clause) in `internal/slhcore`; its HashSLH-DSA
entry points implement the FIPS 205 domain separation and use the
SHAKE functions already present in `golang.org/x/crypto/sha3`.
Key generation clears the temporary entropy buffer and does not let a
caller supplied reader retain a view of the active key. Parsing owns an
independent copy and clears its temporary ASN.1 buffers on return.
This package does not provide certificate or
CRL issuance, path validation, key storage, or a CA protocol.

Specifications: [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final),
[RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html).
