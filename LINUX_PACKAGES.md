# Linux packages and portable archives

## Linux amd64 packages

The 0.4.0 binary distribution has two packages: `bigfoot-ca` for the server
and its five offline maintenance commands, and `bigfoot-cli` for the `bigfoot`
client. Each package is built for Linux amd64 with CGO enabled. The binaries
use `libcrypto.so.3` from OpenSSL 3 for the four Brainpool profiles.
The minimum ABI is 3.0. The development tests used 3.5.10. Verify the
actual runtime version and all four profiles for each planned distribution.
Install `libssl3` or its equivalent provider on Debian-family systems and
`openssl-libs` on RPM-family systems. The packages also
use `libpcsclite.so.1` for the PC/SC integration; DEB packages depend on
`libpcsclite1`, and RPM packages depend on `pcsc-lite-libs`. A PC/SC library
does not itself qualify any PKCS#11 provider or token mechanism.

The packages install executables in `/usr/bin` and license and attribution
files under `/usr/share/doc`. The server package also installs a disabled
`bigfoot-ca.service`, a secret-free `ca.json.example` under `/etc/bigfoot-ca/config` as a conffile and in the documentation, and an installation
preflight that creates and validates the non-login `bigfoot` user and group,
private configuration directories under `/etc/bigfoot-ca`, and durable state
under `/var/lib/bigfoot-ca/db`. It does not generate a CA, active `ca.json`,
password or key, enable or start the service, or run a maintenance command.
Follow the [first-start procedure](INSTALL.md#start-verify-and-inspect-the-service)
to initialize a new static local store once before starting the unit.
The server unit uses `/bin/kill --signal HUP` to reload the running CA. Its
package requires `systemd` and the external `kill` executable from `procps`
(DEB) or `util-linux-core` (RPM). A shell built-in cannot satisfy this unit.
The CLI package does not depend on the service manager or the reload tool.

The DEB package declares `Pre-Depends: passwd` because account creation runs
before unpacking. The RPM declares `shadow-utils` as a dependency and refuses
installation if the account tools are absent before its preinstall script;
the configured packager cannot express an RPM `Requires(pre)` dependency.
Verify dependency ordering on the target RPM transactions before release.
The operator provisions a protected password, runs `bigfoot ca init` under
the service identity, checks the generated configuration, and starts the
service explicitly. Journals go to journald. Package updates refuse an active
service and preserve generated configuration, keys and data; removal leaves
the account and state intact. See [installation](INSTALL.md) for the first-CA
procedure and the service preflight. The maintenance commands
have strict offline and confirmation requirements described in
[`certificates/SQL.md`](certificates/SQL.md) and
[`certificates/ACME_ACCOUNT_ORDERS.md`](certificates/ACME_ACCOUNT_ORDERS.md).
Run `--help` before invoking any of them and make a consistent backup before
an offline repair.

## Portable Linux archives

The [target matrix](INSTALL.md#portable-linux-archives) lists the seven
Linux CPU variants, archive suffixes and the 32-bit MIPS storage setting.
The `bigfoot-ca-portable` server build and `portable` CLI build use
`CGO_ENABLED=0`. Each archive contains one Go binary and the corresponding
notices. The server archive also includes service examples. Package-managed
setup and the five offline utilities remain specific to amd64.

For a binary-only check, use Go 1.27.5 and GoReleaser OSS 2.20.6 in a clean
checkout with the local Go modules available. From the repository root run

```sh
export GOWORK=off
(cd certificates && goreleaser check && goreleaser build --snapshot --id bigfoot-ca-portable)
(cd cli && goreleaser check && goreleaser build --snapshot --id portable)
```

Each command builds seven binaries. Inspect the results with
`go version -m` and compare the CPU options with the target matrix.
The `bigfoot-ca-portable-check` and `portable-check` IDs retain the other
compilation targets and are excluded from archives, DEB and RPM packages.
The binary-only commands above do not create distribution archives.

## Building

Build from a clean, exact Git commit with Go 1.27.5, a C compiler,
`pkg-config`, OpenSSL 3 development headers, PC/SC development headers, `dpkg-deb`, `rpm2cpio`, `cpio`,
GoReleaser OSS 2.20.6, and Syft 1.58.0. The package SBOM helper extracts
each generated package without running its installation scripts, then scans
its installed files so embedded Go dependencies appear in the SPDX document.
The two `.goreleaser.yml` files live in `certificates` and `cli`.
Run `ci/check-release-notices.sh` from the repository root and
`goreleaser check` from each module before any release build. The notice
check ensures the archive copies match their original source files. GoReleaser
selects Linux amd64 CGO binaries for the amd64 archives, DEB and RPM packages.
It also selects seven portable server archives and seven matching CLI archives.
Verify that each archive name is unique, ARMv6, ARMv7 and ARM64 are present, and
both MIPS variants identify the hard-float ABI. Check the executable, notices
and SPDX JSON SBOM for each archive and package. Include the portable archives
and their SBOMs in the signed release manifest.
The package configurations leave DEB and RPM unsigned. The release operator
transfers the exact build output to the dedicated signing VM, checks its input
hashes, adds an OpenPGP `origin` signature inside each DEB and a native OpenPGP
signature inside each RPM, then creates `SHA256SUMS` from the final signed
packages and other distributed artifacts. The operator signs this manifest as
`SHA256SUMS.asc` with the same release key. No detached signature is produced
for an individual package. Authenticate the approved public key independently,
verify each embedded package signature and the manifest signature, and check
the hashes before installation. DEB signature verification requires an
explicit `debsig-verify` policy; package installation alone does not establish
that verification occurred. See [installation](INSTALL.md) for the release key
fingerprint and verification procedure.

Builds launched separately from the two modules create distinct
`bigfoot-ca_checksums.txt` and `bigfoot-cli_checksums.txt`, so their checksum
files can coexist. Verify every artifact against its named checksum file and
inspect the executable with `go version -m` to confirm the source revision,
Go toolchain, target architecture, CGO setting, and dependencies. For the CGO builds, confirm the
required GLIBC symbol versions with `readelf --version-info` on the final
binary, and install the exact generated package in each supported distro
before publishing it. The release version and signing key are controlled by
the release operator; a snapshot version is not a public release identity.

GoReleaser runs inside each Go module. Its single-module source archives omit
the other local modules required to rebuild Bigfoot CA, so this configuration
does not distribute those archives. The complete source is the Git revision
recorded in each binary and the release provenance. A binary release does not
imply an independent versioned release of all four Go modules.
