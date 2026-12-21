# Local cryptography module adaptations

This directory is a scoped copy of `golang.org/x/crypto` at version `v0.60.0`,
selected by the repository's `go.work`. Its original BSD-style license and
source notices remain in [`LICENSE`](LICENSE) and the source files.
[`PROVENANCE.tsv`](PROVENANCE.tsv) records the upstream revision
`988db5b9fb6ef97414c924ef49936378bcf0ca9c` and upstream and local
SHA-256 for each of the 266 Go files. Comparison with the published v0.60.0
module found 255 unchanged files and 11 locally adapted files. The global
BSD-3-Clause licence matches the published module. The repository provenance
check verifies local integrity; it does not attest the security of the changes.

Bigfoot CA extends the `ssh` package with the composite SSH certificate
profiles used by the CA and CLI. The additional algorithm handling is local
to this copy until an equivalent change is available upstream. No general
support guarantee for other applications follows from this inclusion.

The upstream README and contribution guide describe the original project;
they are retained as provenance, not as Bigfoot CA support channels. Report
vulnerabilities affecting this included code in Bigfoot CA through the
[repository security policy](../../SECURITY.md).
