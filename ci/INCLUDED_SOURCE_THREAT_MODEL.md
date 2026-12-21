<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# Included source provenance threat model

Revision 1, 21 December 2026. The scope is the local copies of
`golang.org/x/crypto` v0.60.0, `github.com/smallstep/nosql` v0.8.0 and
Trail of Bits `go-slh-dsa` at revision
`15ed0951bd833dd5699dcceddaf614826e3fcb14`. The method is OWASP trust
boundary analysis with STRIDE scenarios. Primary sources are the Go module
proxy with checksum database for the first two modules, and the upstream Git
repository and BSD license for SLH-DSA. Local adaptation notes are claims to
verify, not source evidence.

Assets are the integrity and licence provenance of distributed source, the
security behavior of SSH, storage and SLH-DSA, and the ability to review a
future upstream update. Actors include a maintainer, upstream publisher,
build system and an adversary who can alter a local source or manifest.
The trust boundary is upstream source → pinned local copy → built product.
Upstream source may be defective or compromised; a matching hash proves
identity only, not security.

| Threat | Control | Evidence |
| --- | --- | --- |
| Source substitution or unrecorded adaptation (T/R) | Record exact revision, upstream and current SHA-256 per Go file; fail on mismatch or unlisted files | Verified module sums or pinned Git revision, manifest checker and negative tests |
| Licence or notice loss (T/R) | Preserve upstream notices, identify file-level SPDX notices or inherited global licence | Source/header comparison and matching global licences |
| Path or symlink escape during checking (E/I) | Accept only relative, confined regular files with bounded size | Traversal, symlink and oversized-input tests |
| Local cryptographic or storage regression (S/T/E) | Review changed files and run relevant behavior tests; a manifest check is only integrity evidence | SSH, NoSQL and SLH-DSA test campaigns on the exact candidate |
| Resource exhaustion (D) | Bound file counts and per-file size; avoid fetching or executing source in the checker | Static limits and negative tests |

The expected outcome is a complete, reproducible inventory of Go files and
their upstream relationship. Newly authored files have no upstream hash and
must carry their own licence or inherit the project licence. A provenance
record cannot establish that an adaptation is secure; the relevant tests and
independent review remain required. No residual risk is accepted here.
