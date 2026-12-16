<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0 -->

# Public FIPS 205 sample vectors

These files are published test vectors, not operational private keys.
The private values are permitted only for these tests. They must never be
used for an operational key, deployment example, or fallback secret.
They come from Trail of Bits `go-slh-dsa`, revision
`15ed0951bd833dd5699dcceddaf614826e3fcb14`, under the BSD-3-Clause
terms preserved in `../LICENSE`.

`keygen.json` is copied byte for byte from `slh_dsa/KAT/keygen.json`
(SHA-256 `D69A083F55963D05A8C22280F375B83FC6EE6C475614B16560ABAA755DB0BEA6`).
It contains 120 sample cases across all 12 FIPS 205 parameter sets.

`siggen_pure_deterministic.json` selects every deterministic, external,
Pure group from `slh_dsa/KAT/sigGen.json` (source SHA-256
`DB199E7D68034910E51A1497785B0BE57FCEF57EDB177ACC994E6DDCE0D9C721`).
It contains 84 cases across the same 12 parameter sets.

`siggen_selected_rfc9909.json` selects one published case for each of the
12 deterministic pre-hash groups, 12 randomized Pure groups, and 12
randomized pre-hash groups. The pre-hash case uses the hash fixed by the
RFC 9909 profile binding for its parameter set; randomized cases retain
the published `additionalRandomness`. Its SHA-256 is
`8132B781C9CD33119EC928E96458B81CE4CA6393F181ED73E323C72804C7A9F8`.
The internal signature interface and pre-hashes outside the RFC 9909
profile binding are outside this test selection.

Both derived files preserve upstream group IDs, case IDs, and selected
fields. Their selection predicates and source hashes above allow
reproduction from the published FIPS 205 sample data.
