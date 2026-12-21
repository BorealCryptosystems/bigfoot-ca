# Linux amd64 packages

The initial binary distribution has two packages: `bigfoot-ca` for the server
and its five offline maintenance commands, and `bigfoot-cli` for the `bigfoot`
client. Each package is built for Linux amd64 with CGO enabled. The binaries
use `libpcsclite.so.1` for the PC/SC integration; DEB packages depend on
`libpcsclite1`, and RPM packages depend on `pcsc-lite-libs`. A PC/SC library
does not itself qualify any PKCS#11 provider or token mechanism.

The packages install executables in `/usr/bin` and license and attribution
files under `/usr/share/doc`. They do not create a CA, install a systemd unit,
start a service, modify existing configuration or data, or run a maintenance
command during installation. An operator must create the CA configuration and
secrets and arrange service management separately. The maintenance commands
have strict offline and confirmation requirements described in
[`certificates/SQL.md`](certificates/SQL.md) and
[`certificates/ACME_ACCOUNT_ORDERS.md`](certificates/ACME_ACCOUNT_ORDERS.md).
Run `--help` before invoking any of them and make a consistent backup before
an offline repair.

## Building

Build from a clean, exact Git commit with Go 1.27.5, a C compiler,
`pkg-config`, PC/SC development headers, `dpkg-deb`, `rpm2cpio`, `cpio`,
GoReleaser OSS 2.20.6, and Syft 1.58.0. The package SBOM helper extracts
each generated package without running its installation scripts, then scans
its installed files so embedded Go dependencies appear in the SPDX document.
The two `.goreleaser.yml` files live in `certificates` and `cli`.
Run `ci/check-release-notices.sh` from the repository root and
`goreleaser check` from each module before any release build. The notice
check ensures the archive copies match their original source files. GoReleaser
builds the Linux amd64 CGO binaries, archives, DEB and RPM packages, and SPDX
JSON SBOMs for the archives and packages. It also compiles the historical
portable targets with CGO disabled to preserve their build coverage; those
portable binaries are not included in the initial distribution artifacts.
The release configuration requires an
operator-provided, authorized GPG key path in `GPG_PRIVATE_KEY_FILE` for
package signing. Do not use an unapproved key. The current configurations do
not sign checksum files; an official release needs an approved signing
decision and verification procedure for those files.

Builds launched separately from the two modules create distinct
`bigfoot-ca_checksums.txt` and `bigfoot-cli_checksums.txt`, so their checksum
files can coexist. Verify every artifact against its named checksum file and
inspect the executable with `go version -m` to confirm the source revision,
Go toolchain, target architecture, CGO setting, and dependencies. Confirm the
required GLIBC symbol versions with `readelf --version-info` on the final
binary, and install the exact generated package in each supported distro
before publishing it. The release version and signing key are controlled by
the release operator; a snapshot version is not a public release identity.

GoReleaser runs inside each Go module. Its single-module source archives omit
the other local modules required to rebuild Bigfoot CA, so this configuration
does not distribute those archives. The complete source is the Git revision
recorded in each binary and the release provenance. A binary release does not
imply an independent versioned release of all four Go modules.
