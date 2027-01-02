# Executable names

The Bigfoot CA source modules build the CA, CLI and offline maintenance
commands. The primary public executables are:

| Source package | Executable | Package name |
| --- | --- | --- |
| `certificates/cmd/bigfoot-ca` | `bigfoot-ca` | `bigfoot-ca` |
| `cli/cmd/bigfoot` | `bigfoot` | `bigfoot-cli` |

Each [portable Linux archive](INSTALL.md#portable-linux-archives) contains
one product executable. The server archive carries `bigfoot-ca` and the CLI
archive carries `bigfoot` inside its versioned directory. The CLI archive
uses the prefix `bigfoot_linux_`, while the DEB and RPM use `bigfoot-cli`.

The Linux amd64 `bigfoot-ca` package also installs five offline maintenance
commands: `bigfoot-sql-init`, `bigfoot-acme-orders-v3-index`,
`bigfoot-acme-slh-index`, `bigfoot-acme-external-reconcile`, and
`bigfoot-pop-repair`. They are built from the same source revision and version
as the server. Keeping them in the server package avoids a separately
versioned maintenance tool acting on a newer CA schema. Each command prints
its usage with `--help` and its build version with `--version`; neither action
opens CA data. Installation does not run any maintenance command, initialize a
CA, or start a service. Their mutating modes require the offline conditions
and operator inputs described in `certificates/SQL.md` and
`certificates/ACME_ACCOUNT_ORDERS.md`.

Build from the relevant module with `go build ./cmd/bigfoot-ca` or
`go build ./cmd/bigfoot`. `go install` uses the same executable names; Windows
adds `.exe`. Existing invocations of `step-ca` and `step` must be updated to
`bigfoot-ca` and `bigfoot` respectively. The service unit is named
`bigfoot-ca.service`. No alias for the old command names is installed.
The Docker image installs the bundled KMS helper as `bigfoot-kms-plugin`,
and the CLI searches for plugin executables with the `bigfoot-` prefix.

The default profile directory is `~/.bigfoot`, selected by `BIGFOOTPATH`.
The Linux `bigfoot-ca` package creates the non-login `bigfoot` system user and
group and installs `bigfoot-ca.service`; it does not enable or start the unit.
The active CA configuration, password and keys are initialized separately.
The command does not discover or migrate the upstream `~/.step` or
`/etc/step-ca` data. Keep the two products' data in separate directories.

The Docker initializer uses `DOCKER_BIGFOOT_INIT_*`, and Bigfoot CLI
configuration variables use `BIGFOOT_*` instead of their upstream `STEP_*`
names; diagnostic output uses `BIGFOOTDEBUG` instead of `STEPDEBUG`. New CAs
use `bigfoot` as the default super-admin subject unless `--admin-subject` is
provided. Existing provisioner policies that refer to `step` must be reviewed
before migrating an old `ca.json` into the admin database. Update deployment
manifests explicitly. Historical changelogs remain attribution or reference material.

Protocol identifiers such as the ACME attestation format `step`, the JWT
issuer `step-ca-client/1.0`, and legacy SSH template keys are kept for wire
compatibility. They are not executable names or configuration search paths.

`bigfoot ca init --helm` generates values for the bundled
`charts/bigfoot-ca` Helm chart. Build and load the `bigfoot-ca` and
`bigfoot-ca-bootstrap` images from this repository, then set their image names
and tags in the values before installing. The GoReleaser configurations for
both applications retain local Bigfoot builds and disable external releases
and Cosign signing. GoReleaser leaves the DEB and RPM packages unsigned;
the approved release procedure adds an integrated OpenPGP `origin` signature
to each DEB and a native OpenPGP signature to each RPM, then signs the final
`SHA256SUMS` as `SHA256SUMS.asc` with the Bigfoot CA package signing key. The release
configurations have no upstream package, bucket, WinGet or Scoop destination.
A future release pipeline requires an explicitly configured Bigfoot
destination and signing policy, with qualification before use.
