# Install and operate Bigfoot CA on Linux

This guide describes the Linux amd64 distribution configured in this source tree. It is not an announcement that a public release, signing key, or package repository exists. Before using a release artifact, confirm its exact version, checksum, signature and qualification record. The [package build guide](LINUX_PACKAGES.md) describes how the artifacts are produced; [capabilities](CAPABILITIES.md) distinguishes implemented, conditional and qualified operations.

## Platforms, artifacts and dependencies

The initial package target is Linux x86-64 (`amd64`) with CGO enabled. The `bigfoot-ca` DEB or RPM contains the server and five offline tools: `bigfoot-sql-init`, `bigfoot-acme-orders-v3-index`, `bigfoot-acme-slh-index`, `bigfoot-acme-external-reconcile` and `bigfoot-pop-repair`. The separate `bigfoot-cli` package contains `bigfoot`. GoReleaser also configures archives and compiles portable CGO-disabled targets for build coverage; those portable binaries are not the initial Linux package distribution. No distribution beyond Linux amd64 is qualified by the package definition alone.

The DEB depends on `libpcsclite1`; the RPM depends on `pcsc-lite-libs`. A PC/SC library does not supply a PKCS#11 module, token, PIN, database server or HSM. A conventional local CA needs writable persistent storage and protected certificate/key material. SQL deployments need a provisioned PostgreSQL or MySQL server and separate initialization and runtime identities. PKCS#11 deployments need the provider's compatible module, token, mechanisms and operational procedures. The package does not install those services.

Packages install executables under `/usr/bin` and notices under `/usr/share/doc`. They do **not** create a CA, create a system account, install a systemd unit, start a service, change configuration or data, or run an offline repair. The source units in [`certificates/systemd`](certificates/systemd/README.md) and [`cli/systemd`](cli/systemd/README.md) are optional operator-managed files.

## Verify an artifact before installation

Use the checksum file named for the package family, `bigfoot-ca_checksums.txt` or `bigfoot-cli_checksums.txt`, from the same candidate. Match the exact package filename and SHA-256 digest. A checksum downloaded beside an artifact checks transfer integrity; it does not authenticate its publisher. Inspect package metadata and installed file lists with `dpkg-deb --info` and `dpkg-deb --contents` for DEB, or `rpm -qip` and `rpm -qlp` for RPM. Compare the version and architecture with the intended deployment.

GoReleaser configures an origin signature for DEB and a package signature for RPM, with an operator-supplied `GPG_PRIVATE_KEY_FILE`. A configuration entry does not prove any artifact was signed. **No approved public key fingerprint, DEB verification policy, signed checksum, or verified release artifact is established here.** Obtain the release authority's independently authenticated key fingerprint and verification procedure before installing an official package. For RPM, `rpmkeys --checksig <package.rpm>` is meaningful only after the approved key has been installed in the trusted RPM keyring. For DEB, `debsig-verify <package.deb>` requires a policy for the approved origin key; ordinary `dpkg` installation does not establish this origin-signature check. If the required key or policy is unavailable, signature verification is `NOT RUN` and the artifact is not admitted as authenticated. Do not treat an unsigned checksum as a replacement.

SPDX JSON SBOMs are configured for archives and packages. Inspect the SBOM for the exact artifact and compare its package identity and checksum before relying on it. [License and attribution notices](LICENSE) remain part of the distribution. Source archives emitted by a single Go module omit other local modules; use the recorded complete Git revision when source reconstruction is required.

## Install or update the packages

After completing the release-specific verification, use the package manager for the chosen format. Supply paths to the exact approved files, rather than selecting an arbitrary wildcard:

```sh
# Debian or Ubuntu
sudo apt install /path/to/bigfoot-ca_<version>_amd64.deb /path/to/bigfoot-cli_<version>_amd64.deb

# Fedora, Rocky Linux or another compatible RPM system
sudo dnf install /path/to/bigfoot-ca_<version>_x86_64.rpm /path/to/bigfoot-cli_<version>_x86_64.rpm
```

Actual filenames come from the release manifest and may differ from these illustrative placeholders. Package-manager dependency resolution supplies the declared PC/SC library. Check `bigfoot-ca --version`, `bigfoot --version` and each offline tool's `--help` against the approved release manifest. The package configuration alone does not establish that every named distribution or lifecycle operation passed installation tests on the final artifact.

For an update, stop the CA and all writers, take and verify a consistent backup, check release-specific schema and key-provider compatibility, then install the exact new packages with the same package manager. Inspect startup diagnostics and exercise the intended issuance/renewal path before reopening traffic. There is no automatic migration of old authority roles or SQL v1/v2 schemas. Do not restart a CA that reports a role, schema, key or continuity mismatch; restore the coherent backup or follow the documented offline procedure. Downgrade safety is not established by package installation.

To remove the binaries, stop and disable operator-managed services first, then remove `bigfoot-ca` and `bigfoot-cli` through `apt remove` or `dnf remove`. Inventory and retain or securely dispose of operator-created configuration, keys, databases, backups and token objects under your own retention policy. Package removal is not a data erasure or key rotation procedure.

## Initialize a local CA and listeners

The `bigfoot ca init` command creates a new PKI. Choose the issuer profile, deployment type, DNS names, listener addresses and secret source before running it. The supported flags include `--deployment-type`, `--name`, repeatable `--dns`, `--address`, `--acme-address`, `--acme-public-url`, `--acme`, `--x509-profile`, `--password-file` and `--provisioner-password-file`; inspect `bigfoot ca init --help` for the exact candidate. `--acme` adds a default ACME provisioner for a standalone CA; linked deployments require an explicit provisioner command. The API listener and ACME listener are separate configuration fields. Set an HTTPS public ACME origin that matches the deployed route and certificate; opening a port does not configure a reverse proxy or firewall.

For a systemd deployment, the supplied unit expects the service account `bigfoot`, `BIGFOOTPATH=/etc/bigfoot-ca`, `/etc/bigfoot-ca/config/ca.json`, `/etc/bigfoot-ca/password.txt` and writable `/etc/bigfoot-ca/db`. Create the account and private directories, and provision the password through an approved secret mechanism before initialization. Run initialization under the intended service identity and inspect the generated `ca.json`, root/intermediate certificates, key references and provisioners. Keep private keys, password files and DSNs accessible only to the service identity and authorized backup operators; never place a PIN or password in a process argument or log. For a classical standalone example, adapt the hostnames, addresses and paths to your deployment:

```sh
sudo -u bigfoot env BIGFOOTPATH=/etc/bigfoot-ca bigfoot ca init \
  --deployment-type=standalone --name='Example CA' \
  --dns=ca.example.invalid --address=127.0.0.1:9000 \
  --acme-address=127.0.0.1:9001 \
  --acme-public-url=https://ca.example.invalid:9001 \
  --acme --password-file=/etc/bigfoot-ca/password.txt
```

This is a command template, not a tested deployment of `ca.example.invalid`. Supply a real reachable name, trust anchor, provisioner credentials, TLS routing and storage paths. Review the [issuer profile constraints](CAPABILITIES.md) before selecting ML-DSA, SLH-DSA, composite or MTC modes. MTC remains experimental and has additional log, mirror, lifecycle and continuity stores.

## Configure systemd explicitly

Review [`certificates/systemd/bigfoot-ca.service`](certificates/systemd/bigfoot-ca.service), then install it as `/etc/systemd/system/bigfoot-ca.service` only after its user, paths, listener privileges and sandbox match the deployment. `systemctl daemon-reload` and `systemctl enable --now bigfoot-ca.service` are operator actions; the package does not perform them. The unit requires a nonempty config and password file, uses `--password-file`, allows writes to `/etc/bigfoot-ca/db`, and has a reload signal. Confirm that a reload preserves the intended authority state before automating it. The default sandbox may be too restrictive for a PKCS#11 token or its device; define and test the smallest required device and filesystem access for that provider. Do not broadly disable sandboxing to make a token appear usable.

The optional CLI renewal units in [`cli/systemd`](cli/systemd/README.md) need their own certificate paths and `BIGFOOTPATH`. Installing the CA package does not enable those timers.

## Initialize a new SQL authority

Provision an empty PostgreSQL or MySQL database/schema and separate initialization and runtime principals. Put the initialization DSN in a private, regular JSON file; keep the less privileged runtime DSN in the CA configuration. The files must identify the same driver and logical database. A classic SQL authority, including a PQC issuer, requires a canonical nonzero `authority.authorityId` UUID. Inspect the target without DDL, inspect it independently with database administration tools, exclude the runtime principal and its sessions, then initialize against the exact inspected digest:

```text
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> --inspect-target
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> \
  --init-principal <initializer> --service-principal <runtime-principal> \
  --expected-target-sha256 <inspected-64-hex-digest> --offline-confirmed
```

The digest is a target observation, not a secret or a durable authority identity. Reinspect after a server restart. The initializer rejects an occupied or ambiguous schema and does not migrate an existing v1/v2 SQL role. MySQL may leave a partial schema after an interrupted DDL sequence; inspect and recreate it offline rather than rerunning the initializer blindly. MTC SQL authorities require separately initialized view and optional lifecycle databases and their domain IDs. Follow the [full store sequence](certificates/SQL.md#new-sql-authority); this short template is insufficient for MTC. PostgreSQL positive initialization has been exercised on a synthetic isolated database in release qualification; the runtime service principal, MySQL and multi-store recovery still need their own final-artifact evidence.

## PKCS#11 and SoftHSM

PKCS#11 is conditional on the selected module, token, mechanisms and key attributes. For PQ keys, configure an absolute module path, its SHA-256 pin, an explicit positive signing timeout, a token selection and a private `pin-source` file in the KMS URI; key URIs select distinct object `id` and `object` values. Do not put `pin-value` in `ca.json`. For an ML-DSA, SLH-DSA or composite issuer, initialize with explicit root and intermediate token key URIs, inspect token objects created on a failed attempt before retrying, and test that the issuer certificate still matches the token signer after restart. See [PKCS#11 profiles](crypto/kms/pkcs11/PQ_PROFILES.md) for exact flags and mechanisms.

SoftHSM is a test provider, not evidence that a production token implements PQ mechanisms. Its Cryptoki 2.40 capability was insufficient for the assessed PQ and Ed25519 profiles; unsupported mechanisms must fail without software fallback. The available SoftHSM tests exercise the real token paths applicable to its mechanisms. Token provisioning, backup and recovery are provider-specific and are not performed by the package. Protect module files and parent directories against replacement; a module hash does not prevent every replacement race before dynamic loading.

## Backup, restore and interrupted operations

Stop writers and signers before a consistent backup. Record the exact software version, CA configuration and secret references, issuer chain, key files or HSM object inventory, authority database, and all separately configured MTC view/lifecycle stores. Use the database engine's consistent backup/restore process for SQL; copying live database files is not a generic snapshot procedure. Verify backup contents and restore them together under the intended authority identity. Do not export token private keys unless the provider and key policy explicitly permit it.

After restoration, validate the configured and durable authority role, ACME schema markers, issuer certificate/key binding, SQL target and MTC domain IDs before serving traffic. A restored MTC store with a different domain ID is refused. Inspect uncertain external signing, order or journal effects before retrying; an error after a possible commit is not proof that no certificate was issued. The offline ACME index and reconciliation tools require all CA writers stopped, a consistent backup, explicit `--offline-confirmed`, and the conditions in [SQL storage](certificates/SQL.md) and [ACME order index](certificates/ACME_ACCOUNT_ORDERS.md). `bigfoot-pop-repair` has its own offline backup and refusal rules; inspect `--help` and the [PoP recovery notes](certificates/SQL.md#pop-startup-reads) before use. There is no universal automated restore command or guarantee that every interrupted operation can be replayed.

## Migration from Smallstep

Bigfoot binaries are `bigfoot-ca` and `bigfoot`, not `step-ca` and `step`. Their default profile directory and environment variables changed, and the package does not discover or migrate `~/.step` or `/etc/step-ca`. Keep old and new CA data separate. Review provisioner policies and admin subjects, listener URLs, key providers, schema and clients before attempting an explicit migration. In particular, no automatic migration of existing SQL authority roles, ACME v3 state or MTC stores is offered. The [executable naming guide](BINARY_NAMES.md) identifies retained wire identifiers and the compatibility limits.
