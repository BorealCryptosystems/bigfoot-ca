<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0 -->

# SLH-DSA primitive

This package is adapted from Trail of Bits `go-slh-dsa`, revision
`15ed0951bd833dd5699dcceddaf614826e3fcb14` (BSD-3-Clause); its
copyright and redistribution terms are preserved in [LICENSE](LICENSE).
The adapted implementation is maintained in this module's source tree;
it does not import or require the upstream Go module at build time.
[`PROVENANCE.tsv`](PROVENANCE.tsv) identifies every local Go file against
the pinned revision: 6 adapted files, 5 differing only in line endings and
3 newly authored files with Apache-2.0 notices. It records both upstream and
current SHA-256 and the licence applicable to each file. The original
BSD-3-Clause licence matches upstream. The manifest check protects the
inventory from silent drift; the SLH-DSA tests establish behavior separately.
The new `hash.go`, `hash_test.go`, and `kat_test.go` files are
BorealCryptosystems contributions under Apache-2.0, as marked in their
file headers and covered by the module's Apache-2.0 license. The public
sample vectors in `testdata` retain the upstream BSD-3-Clause terms.
The public Pure API remains available. The added HashSLH-DSA API applies
FIPS 205 Algorithms 23 and 25 with the four RFC 9909 pre-hash choices.

The locally adapted upstream code changes six Go files:

- `slh_dsa.go` binds key loading and signing modes to the fork, defines
  buffer ownership, and clones a public key before exporting it.
- `params.go` changes local imports, bounds and clears SHA-2 buffers,
  and normalizes SHAKE parameter names.
- `internal/slh_dsa.go` strengthens key equality and import validation
  and clears controlled buffers.
- `internal/fors.go`, `internal/wotsplus.go`, and `internal/xmss.go` clear
  intermediate secret-derived nodes; `xmss.go` also removes an obsolete
  branch comment.

Five other upstream Go files differ only by CRLF-to-LF conversion. The
new `hash.go` implements HashSLH-DSA using `golang.org/x/crypto/sha3`;
`hash_test.go` and `kat_test.go` add tests, including published FIPS 205
vectors. The test vectors are public samples, never operational keys.
The original BSD-3-Clause notices remain on adapted files, while the
new Go files and this documentation carry Apache-2.0 headers.

The adaptation removes avoidable secret-key serialization copies and
validates an imported key's public root. Entropy provided by an external
reader is copied into key-owned storage, then the reader-visible buffer
is cleared. Signing random buffers are cleared on success and failure.
These operations control explicit buffers owned by this package; Go
does not guarantee erasure of compiler-generated copies or memory
outside the package's ownership.
The active signing key remains in memory for as long as the caller holds
and uses it; this package does not claim complete erasure of that key.
