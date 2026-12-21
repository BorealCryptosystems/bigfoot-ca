<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# Release notice packaging threat model

Revision 1, 21 December 2026. Scope: copies of the local-source provenance
manifests and licences placed in the Linux amd64 CA and CLI archives, DEB and
RPM packages. Method: OWASP trust-boundary analysis and STRIDE. Sources:
[`INCLUDED_SOURCE_THREAT_MODEL.md`](INCLUDED_SOURCE_THREAT_MODEL.md), the three
local `PROVENANCE.tsv` inventories, GoReleaser OSS 2.20.6 configuration and
the package payload inspection on candidate `c753574`.

Assets: file-level origin and licence traceability for distributed binaries.
Actors: maintainer, build system, package consumer and an adversary who can
modify a source file, manifest or package input. Boundary: tracked source →
release-notices copy → archive/package → consumer. The local copies are
untrusted until their bytes match the tracked source. A matching manifest
proves identity, not security of an adaptation.

| Threat | Control | Evidence |
| --- | --- | --- |
| T/R: stale or omitted manifest obscures adapted files | Include all three TSV inventories in both product archives and packages; compare byte-for-byte with the tracked sources before build | Notice checker positive and mismatch negative; inspect archive, DEB and RPM payloads |
| I/E: path escape or substituted file contaminates the package | Fixed local source paths in GoReleaser, bounded regular files in the source inventory checker | Config review, provenance checker and package payload inspection |
| D: excessive metadata causes unbounded packaging or SBOM work | Reuse the existing bounded TSV files; scan extracted package with a bounded build supervisor | Source file sizes, package build logs and SBOM results |

Residual limitations: a package checksum or SBOM is not a signature; source
provenance does not establish functional safety. No release admission follows
until the exact integrated package is built, inspected and authenticated.
