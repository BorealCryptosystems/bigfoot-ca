# Install and operate Bigfoot CA on Linux

This guide covers Bigfoot CA 0.4.0 on Linux, including [portable archives](#portable-linux-archives) and the amd64 packages. The example filenames do not indicate release or qualification status. Before using a published artifact, confirm its exact version, checksum, signature and qualification record. The [package build guide](LINUX_PACKAGES.md) describes how the artifacts are produced; [capabilities](CAPABILITIES.md) distinguishes implemented, conditional and qualified operations.

## Platforms, artifacts and dependencies

The 0.4.0 package target is Linux x86-64 (`amd64`) with CGO enabled. The `bigfoot-ca` DEB or RPM contains the server and five offline tools: `bigfoot-sql-init`, `bigfoot-acme-orders-v3-index`, `bigfoot-acme-slh-index`, `bigfoot-acme-external-reconcile` and `bigfoot-pop-repair`. The separate `bigfoot-cli` package contains `bigfoot`. The amd64 archives use the same CGO builds. The seven additional Linux targets use separate server and CLI archives without CGO.

The DEB requires `libpcsclite1` and `libssl3` (3.0 or later). The RPM requires `pcsc-lite-libs` and `openssl-libs` (3.0 or later). The Brainpool profiles use `libcrypto.so.3`. The server package also requires systemd, account management tools (`passwd` on DEB, `shadow-utils` on RPM) and the external `/bin/kill` for service reloads (`procps` on DEB, `util-linux-core` on RPM). Use a package manager that resolves dependencies. A PC/SC library does not supply a PKCS#11 module, token, PIN, database server or HSM. A conventional local CA needs writable persistent storage and protected certificate/key material. SQL deployments need a provisioned PostgreSQL or MySQL server and separate initialization and runtime identities. PKCS#11 deployments need the provider's compatible module, token, mechanisms and operational procedures. The package does not install those services.

Packages install executables under `/usr/bin` and notices under `/usr/share/doc`. The server package creates the non-login `bigfoot` user and group, private directories under `/etc/bigfoot-ca`, durable `/var/lib/bigfoot-ca/db`, a link from `/etc/bigfoot-ca/db` on a fresh installation, and a vendor `bigfoot-ca.service` unit. It ships a secret-free `ca.json.example` as a protected conffile at `/etc/bigfoot-ca/config/ca.json.example` and a documentation copy under `/usr/share/doc/bigfoot-ca/examples`, but does **not** generate an active CA configuration, password, key, or database content. The unit is disabled and inactive until the operator initializes the CA and explicitly starts it. The CLI renewal units in [`cli/systemd`](cli/systemd/README.md) remain optional operator-managed files. Installation runs no offline repair.

## Portable Linux archives

Choose the server and CLI from the same release. On a split installation,
select the CPU of the host that runs each binary. The archive names use
`bigfoot-ca_linux_<version>_<target>.tar.gz` for the server and
`bigfoot_linux_<version>_<target>.tar.gz` for the CLI. For example, an
ARMv7 pair uses `bigfoot-ca_linux_0.4.0_armv7.tar.gz` and
`bigfoot_linux_0.4.0_armv7.tar.gz`. Check the actual file list against the
signed manifest before extracting either archive.

| Linux CPU | Archive target | Go build settings | ML-DSA-44 scenario |
| --- | --- | --- | --- |
| x86 32-bit | `386` | `GOARCH=386 GO386=sse2` | Native on x86-64 WSL2 |
| ARMv6 | `armv6` | `GOARCH=arm GOARM=6` | QEMU arm1176 |
| ARMv7 | `armv7` | `GOARCH=arm GOARM=7` | QEMU cortex-a7 |
| AArch64 | `arm64` | `GOARCH=arm64 GOARM64=v8.0` | QEMU cortex-a53 |
| MIPS 32-bit, big-endian | `mips_hardfloat` | `GOARCH=mips GOMIPS=hardfloat` | QEMU 24Kf with FileIO |
| MIPS 64-bit, big-endian | `mips64_hardfloat` | `GOARCH=mips64 GOMIPS64=hardfloat` | QEMU MIPS64R2-generic |
| PowerPC 64-bit, little-endian | `ppc64le` | `GOARCH=ppc64le GOPPC64=power8` | QEMU power8 |

Both MIPS targets require hardware floating-point support. Little-endian
MIPS and soft-float binaries are outside this selection. The ARMv6 and ARMv7
targets require the floating-point instructions of the selected Go ARM level.

The [tested source revision](https://github.com/BorealCryptosystems/bigfoot-ca/commit/ed0e8983a4b4d93b2d193ea869ae749e2813f079)
used Go 1.27.5 with `CGO_ENABLED=0` and QEMU user mode 10.2.1 where indicated.
On each target, the local CLI created an ML-DSA-44 root and intermediate,
obtained and verified a leaf, and repeated issuance and verification after
the server restarted on the same store. OpenSSL 3.5.10 independently verified
both chains. Each CLI rejected an unrelated root. The 386 CLI also verified
the second leaf from the six emulated targets. These results cover this local
X.509 scenario. Hardware-specific behavior, other protocols and the contents
of any distributed archive require their own evidence.

### Install and configure a portable pair

1. [Verify the signed manifest](#verify-an-artifact-before-installation) and the hashes of both
   archives. Extract each into an empty private directory. Install the
   `bigfoot-ca` executable and the `bigfoot` executable from the CLI's
   versioned directory on the intended hosts.
2. Check `bigfoot-ca version`, `bigfoot version` and the
   [capability reports](CAPABILITIES.md#portable-linux-builds). Portable builds
   omit PKCS #11, the YubiKey KMS and the four OpenSSL-backed Brainpool profiles.
3. Provision a dedicated unprivileged service identity, a private persistent
   `BIGFOOTPATH`, passwords and logging. The server archive includes example
   systemd files that assume the package paths and user. Extracting an archive
   does not provision accounts, create state directories or install a unit.
   The five offline maintenance tools are confined to the amd64 distribution.
4. Run `bigfoot ca init` for a fresh authority under the service identity.
   Review the generated configuration, including the store location and
   listener addresses. Apply the MIPS setting below if needed. Follow the
   [first-start instructions](docs/local-authority-store.md#first-start-with-bbolt-or-badger)
   for a standalone authority with static administration. Use
   `--initialize-local-store` once and omit it on every restart.

### MIPS 32-bit with Badger v2

Before the **first server start**, set `db.badgerFileLoadingMode` to
`FileIO` in `$BIGFOOTPATH/config/ca.json`. Keep the generated database
type, actual path and all other settings. This fragment illustrates the
location of the option with an example path.

```json
{
  "db": {
    "type": "badgerv2",
    "dataSource": "/var/lib/bigfoot-ca/db",
    "badgerFileLoadingMode": "FileIO"
  }
}
```

On 32-bit MIPS the default value-log mapping failed at startup with
`Mmap value log file` and `cannot allocate memory`. Badger v2 requests
nearly 2 GiB of contiguous virtual address space for this mapping. FileIO
uses file operations for the value log. Bigfoot passes the setting through
NoSQL and never switches modes automatically. This setting depends on the
server CPU even when another machine generates the configuration. MIPS64
completed the same scenario with the default settings. If initialization
already failed, follow the [store guidance](docs/local-authority-store.md)
before any further action.

## Storage and client compatibility

For a new service, review the [mTLS bootstrap and credential separation procedure](docs/service-identities.md).
Create and test the first transport identity while enrollment is available on a protected listener.
The service checks the exact issued certificate and its revocation status.
A trusted chain alone cannot substitute for an issuance record.
Keep a separately authorized recovery identity and test access before changing the listener.

Bigfoot CA 0.4.0 requires a fresh authority store and matching clients.
There is no in-place migration from 0.3.x. Keep any earlier authority,
its keys and state separate. Never point the new server at its database.
Review the [HTTP routes](docs/HTTP_API_MIGRATION.md) and create new
[KEM orders](cli/docs/ml-kem.md) using the 0.4.0 ACME PoP dialect.

Check the TLS policy for duplicate fields, empty lists, nulls and
conflicting settings. Use `pqClientTLSProfile` only for the strict
ML-DSA-87 policy. Remove it before setting independent controls.
Restart after changing policy and expire earlier sessions or rotate ticket
keys when tightening it. The default TLS 1.3 signature list includes
twelve experimental pure SLH-DSA schemes alongside ML-DSA and classical
schemes. This alone does not require client authentication.

For an SLH-DSA authority the dedicated service identity is not an outbound
webhook client certificate. Its intermediates do not extend client trust.
Check webhook authentication and test both listeners with the intended
credentials.

## Verify an artifact before installation

Match the exact archive or package filename and SHA-256 digest in the signed release `SHA256SUMS` manifest. The build also emits `bigfoot-ca_checksums.txt` and `bigfoot-cli_checksums.txt` for the respective package families; an unsigned checksum downloaded beside an artifact checks transfer integrity but does not authenticate its publisher. For a portable archive, verify its entry in the signed manifest and inspect the file list with `tar -tzf` before extraction. For a DEB or RPM, inspect package metadata and installed file lists with `dpkg-deb --info` and `dpkg-deb --contents` for DEB, or `rpm -qip` and `rpm -qlp` for RPM. Compare the version and architecture with the intended deployment.

The approved release procedure signs each DEB internally with an OpenPGP `origin` signature and each RPM with its native OpenPGP signature on the dedicated signing VM, after checking the hashes received from the build. It then creates `SHA256SUMS` from the final signed packages and other distributed files, and signs that manifest as `SHA256SUMS.asc`. There are no separate `.deb.asc` or `.rpm.asc` files. The release public key is [included here](release-keys/bigfoot-ca-packages-2026.asc); its full fingerprint is `710D179E7EE55DBCF58B76834BD0897750C259BC` and its identity is `Boreal Cryptosystems Bigfoot CA Package Signing <boreal@borealcryptosystems.com>`. Authenticate that fingerprint through an independent maintainer channel before trusting the key. Verify the exact DEB with `debsig-verify` and a policy bound to this key, or the RPM with `rpmkeys --checksig` after importing this key into a trusted RPM keyring. Verify the manifest with `gpg --verify SHA256SUMS.asc SHA256SUMS`, then check every listed hash with `sha256sum -c SHA256SUMS` from the artifact directory. A DEB installation does not itself establish that its embedded signature was checked; set up the `debsig-verify` policy before installation. GitHub display of a signing key is not a substitute for independently checking its fingerprint. This guide does not establish that any particular release artifact has already been signed or verified.

SPDX JSON SBOMs are configured for archives and packages. Inspect the SBOM for the exact artifact and compare its package identity and checksum before relying on it. [License and attribution notices](LICENSE) remain part of the distribution. Source archives emitted by a single Go module omit other local modules; use the recorded complete Git revision when source reconstruction is required.

## Install or update the packages

After completing the release-specific verification, use the package manager for the chosen format. Supply paths to the exact approved files, rather than selecting an arbitrary wildcard:

```sh
# Debian or Ubuntu
sudo apt install ./bigfoot-ca_0.4.0-1_amd64.deb ./bigfoot-cli_0.4.0-1_amd64.deb

# Fedora, Rocky Linux or another compatible RPM system
sudo dnf install ./bigfoot-ca-0.4.0-1.x86_64.rpm ./bigfoot-cli-0.4.0-1.x86_64.rpm
```

Run the commands from the directory containing the verified packages. Use the exact filenames from the signed manifest. Package-manager dependency resolution supplies the declared PC/SC and OpenSSL libraries. Check `bigfoot-ca --version`, `bigfoot --version` and each offline tool's `--help` against the approved release manifest. The package configuration alone does not establish that every named distribution or lifecycle operation passed installation tests on the final artifact.

Before updating an existing 0.4.0 installation, stop all writers and verify a consistent backup. Check storage and key-provider compatibility. If the CA reports a role, schema, key or continuity mismatch, keep it offline and follow the documented recovery procedure. Package installation does not establish downgrade safety.

To remove the binaries, stop and disable operator-managed services first, then remove `bigfoot-ca` and `bigfoot-cli` through `apt remove` or `dnf remove`. Inventory and retain or securely dispose of operator-created configuration, keys, databases, backups and token objects under your own retention policy. Package removal is not a data erasure or key rotation procedure.

## Initialize a local CA and listeners

The `bigfoot ca init` command creates a new PKI. Choose the issuer profile, deployment type, DNS names, listener addresses and secret source before running it. The supported flags include `--deployment-type`, `--name`, repeatable `--dns`, `--address`, `--acme-address`, `--acme-public-url`, `--acme`, `--x509-profile`, `--password-file` and `--provisioner-password-file`; inspect `bigfoot ca init --help` for the installed version. `--acme` adds a default ACME provisioner for a standalone CA; linked deployments require an explicit provisioner command. The API listener and ACME listener are separate configuration fields. Set an HTTPS public ACME origin that matches the deployed route and certificate; opening a port does not configure a reverse proxy or firewall.

After installing `bigfoot-ca` and `bigfoot-cli`, verify `getent passwd bigfoot`, `getent group bigfoot`, and mode `0700`/owner `bigfoot:bigfoot` on `/etc/bigfoot-ca/{config,certs,secrets}` and `/var/lib/bigfoot-ca/db`. The package installation refuses incompatible existing identities, directories or database links instead of reassigning them. The package owns only the non-active `ca.json.example` conffile, which the package manager preserves when locally changed. It owns no active `ca.json` or secret: provision `/etc/bigfoot-ca/password.txt` from an approved secret source as `bigfoot:bigfoot`, mode `0600` or `0400`, before initialization. Do not copy the example JSON into `config/ca.json`; `bigfoot ca init` generates the real file, certificates, keys and default client settings. Run it as `bigfoot` with `BIGFOOTPATH=/etc/bigfoot-ca`, then restrict `config/ca.json` to mode `0600` (the initializer currently writes `0644`), and inspect the generated configuration, certificate paths, listener addresses, provisioners and ownership. The default database path follows the package link to `/var/lib/bigfoot-ca/db`. Keep private keys, passwords and DSNs accessible only to the service identity and authorized backup operators; never place a PIN or password value in a process argument or log. This local standalone example uses loopback listeners for initial verification; replace its names and addresses for a real deployment:

```sh
sudo -u bigfoot env BIGFOOTPATH=/etc/bigfoot-ca bigfoot ca init \
  --deployment-type=standalone --name='Example CA' \
  --dns=localhost --provisioner=admin@example.invalid --address=127.0.0.1:9000 \
  --acme-address=127.0.0.1:9001 \
  --acme-public-url=https://localhost:9001 \
  --acme --password-file=/etc/bigfoot-ca/password.txt
```

Supply a real reachable name, trust anchor, provisioner credentials, TLS routing and storage paths before exposing the CA beyond loopback. Review the [issuer profile constraints](CAPABILITIES.md) before selecting ML-DSA, SLH-DSA, composite or MTC modes. MTC remains experimental and has additional log, mirror, lifecycle and continuity stores.

## Start, verify and inspect the service

The server package installs `/usr/lib/systemd/system/bigfoot-ca.service` but
never enables or starts it. Its preflight refuses missing, empty, linked or
wrongly owned active configuration and password files. The password and generated `ca.json` must each be owned by
`bigfoot:bigfoot` and mode `0400` or `0600`. The unit uses `BIGFOOTPATH=/etc/bigfoot-ca`,
runs as `bigfoot`, keeps writable state under `/var/lib/bigfoot-ca/db`, and
sends standard output and errors to journald. Its default listeners use ports
9000 and 9001, so it grants no low-port capability. Check that the selected
addresses and certificates match the deployment before enabling the unit.

```sh
sudo chown bigfoot:bigfoot /etc/bigfoot-ca/config/ca.json
sudo chmod 0600 /etc/bigfoot-ca/config/ca.json
sudo stat -c '%U:%G %a %n' /etc/bigfoot-ca/config/ca.json
sudo systemctl daemon-reload
```

On 0.4.0, the static standalone example above requires one explicit bootstrap
of the empty store. Never use an earlier database or a restored store for
this operation. Keep the listeners isolated. Run in the foreground as the
service identity and stop it cleanly after verification. Skip this step if
`ca init --remote-management` already initialized the local service.

```sh
sudo -u bigfoot env BIGFOOTPATH=/etc/bigfoot-ca bigfoot-ca \
  /etc/bigfoot-ca/config/ca.json --password-file=/etc/bigfoot-ca/password.txt \
  --initialize-local-store
```

Start the normal unit without any initialization flag. If startup fails,
follow [local authority recovery](docs/local-authority-store.md).

```sh
sudo systemctl enable --now bigfoot-ca.service
systemctl is-active bigfoot-ca.service
sudo -u bigfoot env BIGFOOTPATH=/etc/bigfoot-ca bigfoot ca health \
  --ca-url https://localhost:9000 \
  --root /etc/bigfoot-ca/certs/root_ca.crt
sudo journalctl -u bigfoot-ca.service --no-pager -n 50
```

For a standalone CA initialized with `--acme`, verify the separate ACME
listener with an HTTPS GET of `https://localhost:9001/acme/acme/directory`
using the generated root certificate. A healthy API does not by itself prove
that the ACME route is reachable. Inspect journal entries for startup errors
without copying keys or passwords into a report. Journald retention and access
follow the host policy; the package creates no world-readable log file.

Stop the service before updating or removing the package. Its scripts refuse
an active service and never restart it automatically. They preserve the
`bigfoot` identity, generated config, secrets and database on removal; this
avoids data loss and reuse of the retained data's UID. An existing real
`/etc/bigfoot-ca/db` directory is preserved, not replaced with a link. Review
[`certificates/systemd`](certificates/systemd/README.md) before using a custom
SQL store, HSM, PKCS#11 device or port below 1024; an operator-managed systemd
drop-in must grant only the required extra access. Do not disable the sandbox
wholesale to make a provider work. Reload by HUP is supported, but confirm
that the new configuration preserves the intended authority role and listeners.
## Initialize a new SQL authority

Provision an empty PostgreSQL or MySQL database/schema and separate initialization and runtime principals. Put the initialization DSN in a private, regular JSON file; keep the less privileged runtime DSN in the CA configuration. The files must identify the same driver and logical database. A classic SQL authority, including a PQC issuer, requires a canonical nonzero `authority.authorityId` UUID. Inspect the target without DDL, inspect it independently with database administration tools, exclude the runtime principal and its sessions, then initialize against the exact inspected digest:

Both `--config` and `--init-db-config` must name private, regular files without symlink or reparse-point components. On Linux, each file must belong to the effective user and have no group/other permissions. On Windows, its owner must be the current user and its DACL may grant access only to that user, LocalSystem and Administrators. Relative CLI arguments are resolved against the process working directory before these checks. The parser retains the source filename of `ca.json`, but does not rebase every path inside it. For offline PoP repair, a relative local `db.dataSource` resolves against the process working directory; use an absolute datastore path to identify the intended store.

```text
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> --inspect-target
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> \
  --init-principal <initializer> --service-principal <runtime-principal> \
  --expected-target-sha256 <inspected-64-hex-digest> --offline-confirmed
```

The digest is a target observation, not a secret or a durable authority identity. Reinspect after a server restart. The default initialization mode rejects an occupied or ambiguous schema and does not migrate an existing v1/v2 SQL role. For a dedicated administrative service, see [exclusive SQL administration](certificates/SCOPED_POLICIES.md#exclusive-sql-administration). MySQL may leave a partial schema after an interrupted DDL sequence; inspect and recreate it offline rather than rerunning the initializer blindly. MTC SQL authorities require separately initialized view and optional lifecycle databases and their domain IDs. Follow the [full store sequence](certificates/SQL.md#new-sql-authority); this short template is insufficient for MTC.

## PKCS#11 and SoftHSM

PKCS#11 is conditional on the selected module, token, mechanisms and key attributes. For PQ keys, configure an absolute module path, its SHA-256 pin, an explicit positive signing timeout, a token selection and a private `pin-source` file in the KMS URI; key URIs select distinct object `id` and `object` values. Do not put `pin-value` in `ca.json`. For an ML-DSA, SLH-DSA or composite issuer, initialize with explicit root and intermediate token key URIs, inspect token objects created on a failed attempt before retrying, and test that the issuer certificate still matches the token signer after restart. See [PKCS#11 profiles](crypto/kms/pkcs11/PQ_PROFILES.md) for exact flags and mechanisms.

SoftHSM is a test provider, not evidence that a production token implements PQ mechanisms. Its Cryptoki 2.40 capability was insufficient for the assessed PQ and Ed25519 profiles; unsupported mechanisms must fail without software fallback. The available SoftHSM tests exercise the real token paths applicable to its mechanisms. Token provisioning, backup and recovery are provider-specific and are not performed by the package. Protect module files and parent directories against replacement; a module hash does not prevent every replacement race before dynamic loading.

## Backup, restore and interrupted operations

Stop writers and signers before a consistent backup. Record the exact software version, CA configuration and secret references, issuer chain, key files or HSM object inventory, authority database, and all separately configured MTC view/lifecycle stores. Use the database engine's consistent backup/restore process for SQL; copying live database files is not a generic snapshot procedure. Verify backup contents and restore them together under the intended authority identity. Do not export token private keys unless the provider and key policy explicitly permit it.

After restoration, validate the configured and durable authority role, ACME schema markers, issuer certificate/key binding, SQL target and MTC domain IDs before serving traffic. A restored MTC store with a different domain ID is refused. Inspect uncertain external signing, order or journal effects before retrying; an error after a possible commit is not proof that no certificate was issued. The offline ACME index and reconciliation tools require all CA writers stopped, a consistent backup, explicit `--offline-confirmed`, and the conditions in [SQL storage](certificates/SQL.md) and [ACME order index](certificates/ACME_ACCOUNT_ORDERS.md). `bigfoot-pop-repair` has its own offline backup and refusal rules; inspect `--help` and the [PoP recovery notes](certificates/SQL.md#pop-startup-reads) before use. There is no universal automated restore command or guarantee that every interrupted operation can be replayed.

For `bigfoot-pop-repair`, `--config`, `--backup`, `--report`, and optional `--password-file` may be relative to the process working directory; they are resolved before file checks. The CA configuration and password file must be private, regular files under the same Linux UID or Windows owner/DACL rules above. The local CA database and the new backup and report must be placed directly under existing private directories owned by the operator; linked parents, shared parents, and existing output names are refused. The tool creates a fresh backup, diagnoses one order, requires an interactive confirmation digest, and writes an intent and outcome report. Inspect both backup and report after any error before retrying. Prepare private database and output directories before use. For offline local-store mutations, every ancestor must be controlled by the operator so no local actor can rename it, and all writers must be stopped. The tool cannot prove that its backend opened the previously checked store handle. A path substitution during opening remains possible if an ancestor can be renamed. Do not run the mutation if these conditions cannot be established.

## Optional external management services

The onboarding, API-token and team-bootstrap commands contact an
external management service only when the operator supplies its HTTPS URL.
Use a service approved for the deployment. Onboarding sends its token in the
URL path; the service and its proxies may record that path. Run onboarding
only when their logs protect the token, and handle any exposed token through
the service's credential response procedure. The package does not configure
or qualify an external management service.

## Migration from Smallstep

Bigfoot binaries are `bigfoot-ca` and `bigfoot`, not `step-ca` and `step`. Their default profile directory and environment variables changed, and the package does not discover or migrate `~/.step` or `/etc/step-ca`. Keep old and new CA data separate. Review provisioner policies and admin subjects, listener URLs, key providers, schema and clients before attempting an explicit migration. In particular, no automatic migration of existing SQL authority roles, ACME v3 state or MTC stores is offered. The [executable naming guide](BINARY_NAMES.md) identifies retained wire identifiers and the compatibility limits.
