# ML-KEM keys and encapsulation

Copyright 2026 BorealCryptosystems. Licensed under Apache-2.0, as is the
bigfoot-ca crypto module. The KEM engine is CIRCL v1.6.5, a separate
BSD-3-Clause dependency already declared in the module.

This package supports ML-KEM-512, ML-KEM-768 and ML-KEM-1024 from FIPS 203.
It generates decapsulation keys, encapsulates a 32-byte shared secret and
decapsulates ciphertexts. ML-KEM keys cannot sign. `Decapsulate` implements
KEM implicit rejection: a ciphertext of the correct size encrypted to a
different key can produce a different secret without an error. The caller
must authenticate the resulting secret before treating it as possession
of a private key.

`MarshalSPKI` and `ParseSPKI` use the three RFC 9935 OIDs, absent algorithm
parameters and a raw public key in the BIT STRING. `ParsePKCS8` accepts the
`seed`, `expandedKey` and `both` private-key forms; it checks the expanded
key hash, verifies that each imported expanded key decapsulates for its
embedded public key, compares both representations when provided together and checks
an optional outer public key. Unknown OIDs, parameters, wrong lengths,
trailing data and noncanonical encodings are rejected. Optional PKCS#8
attributes are rejected by this version because no attribute semantics
are used by the package. A PKCS#8 version 1 value is accepted only with a
matching outer public key; version 0 must omit it.

`Generate` samples and retains a 64-byte seed, and `DerivePrivateKey`
retains an owned copy of its input seed. `MarshalPKCS8` emits only `seed`
when the private key has one. An imported `both` form is checked, but
re-exported as `seed` only. A key imported as `expandedKey` has no seed
to reconstruct, so it is re-exported as `expandedKey` only. No export
ever duplicates the two private forms in one PKCS#8 object.

The returned PKCS#8 bytes are **unencrypted private material**; callers
must encrypt them before writing them to disk. The library holds both
the seed, when available, and CIRCL's expanded private key in memory.
`Destroy` clears the seed buffer it owns, invalidates the private key,
and releases the reference to CIRCL's expanded key. Go and CIRCL cannot
guarantee that internal copies, the expanded object, or garbage-collected
memory are wiped. The parser clears its own temporary buffers; the caller
owns and must clear its input and returned shared-secret buffers when no
longer needed. Methods are synchronized with `Destroy`.

The package has no filesystem, network, logging or background activity.
It does not issue certificates or implement ACME; those operations belong to
the certificates module. It does not access external KMS keys or
override their non-exportability policies.

`ErrProfile` identifies an unsupported parameter set or OID, `ErrEncoding`
identifies an invalid DER envelope, `ErrKey` identifies an invalid or
inconsistent key, and `ErrCiphertext` identifies a wrong ciphertext length.
These errors are deliberately distinct for local key diagnostics. A
correctly sized but invalid ciphertext does not return `ErrCiphertext`;
the KEM returns an unauthenticated implicit-rejection secret. None of
these errors proves possession of a private key.

The public ACVP FIPS 203 qualification vectors are not copied into this
module. To exercise the package against them, set `BIGFOOT_TEST_MLKEM_ACVP_DIR` to
the directory containing `ML-KEM-keyGen-FIPS203` and
`ML-KEM-encapDecap-FIPS203`, then run
`go test -run '^TestACVPFIPS203$' ./mlkem`. The vectors used for the initial
qualification came from the NIST ACVP Server revision
`f38183487eebff2952da0e5a3441371218acfe3f`, as distributed with the
pinned CIRCL v1.6.5 module. The test covers 75 key-generation vectors and
30 decapsulation vectors across the three parameter sets. These are public
test keys, never operational credentials. Passing these tests does not
constitute cryptographic certification.

The retained `testdata/fuzz/FuzzPKCS8Forms` corpus covers all three parameter
sets and all three RFC 9935 private-key forms with valid and invalid cases.
It stores short recipes rather than private DER. The test reconstructs
non-operational keys in memory; see `testdata/PROVENANCE.md`. The raw DER
fuzzer remains separate so it can exercise arbitrary malformed encodings.
