<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# Initialize and recover a local authority store

Bigfoot CA 0.4.0 starts a new storage baseline. Use an empty location reserved for
one authority. A previous release's database, an interrupted initialization
and a restored database are never valid targets for a new bootstrap. There
is no conversion or migration from 0.3.1.

## First start with bbolt or Badger

Run `bigfoot ca init` for a new CA and inspect its generated configuration.
Set the final database paths before starting a writer. Restrict the parent
directories, configuration, issuer certificate, password file and any path
links to the operating identity and trusted administrators. Only the CA
process may write to the database. Keep the same identity, working directory
and mounts for all subsequent starts.

On a **32-bit MIPS server** using Badger v2, set
[`db.badgerFileLoadingMode` to `FileIO`](../INSTALL.md#mips-32-bit-with-badger-v2)
in the generated `ca.json` before the first start. Keep the configured
database path. Choose this setting for the server even if the CLI that
created the configuration runs on a different CPU.

For a new standalone authority with static administration, the first start
initializes the database and starts the service. Keep listeners isolated until
verification is complete.

```sh
bigfoot-ca /etc/bigfoot-ca/config/ca.json \
  --password-file=/etc/bigfoot-ca/password.txt --initialize-local-store
```

Stop the initial process cleanly after checking its health. Every later
start, including service startup after a reboot, omits the initialization
option.

```sh
bigfoot-ca /etc/bigfoot-ca/config/ca.json \
  --password-file=/etc/bigfoot-ca/password.txt
```

Never add initialization to a systemd unit, container entrypoint, restart
policy or recovery script. A persistent flag can turn a lost volume into a
new database. The [package instructions](../INSTALL.md) show the service
account and password file locations.

* With `ca init --remote-management` on a standalone CA, the explicit
  creation of the first administrator already initializes the database.
  Use the normal startup command from the outset.
* For [ACME PoP](../cli/docs/ml-kem.md), configure the final authority UUID,
  quotas and policies before initialization. Use either the generic option
  or `--initialize-kem-store`. The dedicated option requires PoP. The two
  options cannot be combined.
* An MTC authority needs a canonical, nonzero `authority.authorityId` UUID,
  its separately configured trust identities and reserved stores. Follow the [MTC procedure](../certificates/mtc/README.md).
  For an existing unbound version-3 MTC store, that procedure provides the
  explicit offline `bigfoot-ca mtc bind-identity` command. Do not initialize
  another store or remove existing identity markers to make startup succeed.
* With [RA operations](RA_OPERATIONS.md), set the authority UUID before
  initializing the ordinary store. Enable the journal separately while
  stopped. A configured RA or [retired issuer](issuer-retirement.md) cannot
  initialize a new local database.
* PostgreSQL and MySQL require the [offline SQL initializer](../certificates/SQL.md).
  A CA configured without a persistent database accepts neither local option.

## Identity and interruption

The local role records `bigfoot-local-1` and the authority identity. A
classic authority uses `authority.authorityId` when assigned. Use a stable
identifier without surrounding whitespace, up to 512 bytes. Profiles that
require a canonical UUID retain that requirement. Without an assigned ID,
the binding uses the SHA-256 fingerprint of the first PEM issuing certificate
in `crt` (bundle limit 1 MiB). A remote issuer without such a file requires
an explicit authority ID. MTC records its logical authority UUID separately from its protocol CA ID
and trust and store bindings. Changing
the identity requires separate planning. A successor issuer needs its own
store and a new generation of keys.

The server publishes its role only after preparing the local schema and
checks the role, required tables and ACME markers on every open. A failed
first start may have committed the role. Stop the process, preserve all
stores, inspect them offline and try **normal startup only** if the complete
role is present. For an interrupted initial creation before any activation,
preserve the failed space and explicitly select a different empty location.

For lost or inconsistent state after activation, stop writers. Restore the
original coherent 0.4.0 snapshot and check authority, issuer and retirement
status, revocations, serials, published CRL numbers, pending effects and
continuity evidence against independent protected records before resuming.
A schema marker does not establish freshness. A complete rollback of both
storage and configuration cannot be detected from those same inputs. Never
reuse an outgoing issuer key to initialize a replacement database.

## Suspending and restoring a local authority

1. Stop every process using the authority, including offline writers, disable
   automatic restarts and isolate the service from clients. Work on a private
   copy. Set the top-level field `"restoration": "suspended"` in the owner-only
   configuration before restoring any data. Startup refuses to create handlers,
   including order reads and CRL distribution. A reload is rejected and leaves
   the **previous** service running, so it cannot suspend a live instance.
2. Reconcile the offline copy against independent protected records of the
   issuer and authority, committed serials, outstanding and uncertain operations,
   revoked certificates, published CRL contents and highest CRL number.
   Keep unresolved claims and never sign again for an uncertain commitment.
   Leave the authority suspended if any record is missing or inconsistent.
3. On the independently reconciled, stopped reference copy, run
   `bigfoot-ca recovery digest /absolute/path/to/ca.json`. The configuration must
   be suspended. The command reads the complete store twice without opening a
   writer. It prints a single `sha256:` value with 64 lowercase hexadecimal
   digits. Retain that value separately under operator control. It binds file
   contents, relative names, sizes, database type, configured authority ID and
   issuer profile. Keep the original CA configuration and issuing certificate
   under separate protection. The digest cannot authenticate them or determine
   freshness. Never compute approval from the suspect copy.
4. Stage the exact reconciled bytes in the isolated destination. Replace
   `suspended` with the retained value and start normally without initialization
   flags. Only a cold start can check this value. A mismatch blocks startup.
   Confirm the expected identity, order states, revocations and advancing CRL
   number before restoring access. Remove the field from the configuration
   after successful startup. The service never rewrites it and legitimate
   database changes will invalidate the value on the next start.

The digest supports a single absolute local bbolt file or Badger v1/v2
directory with no separate value directory. The Badger OS lock is excluded.
Use a private parent directory and an operator-controlled path with no links
or concurrent renames. The two reads cost two full scans of the store.
The procedure excludes MTC, RA operations, remote databases and injected
stores. A guard on those deployments keeps startup blocked. Follow the
deployment's own reconciliation procedure and maintain isolation until its
operator has established continuity. Restoring the database and configuration
together can remove the guard or reproduce an old valid pair. Protect the
checkpoint and the recovery procedure independently of the backup.

## Inspect offline ACME proof-of-possession state

Stop every CA writer and signer first. Use the CA working directory and an
operator-controlled tree whose ancestors cannot be replaced. Supply absolute,
owner-only configuration and reference files without symbolic links. The
reference is the protected order URL saved at submission, never a command-line
URL. Omit `--order-file` to inspect only the aggregate.

```sh
bigfoot ca acme pop status --ca-config /private/ca.json \
  --order-file /private/kem.order --json
```

The local diagnostic acquires the embedded store lock. For PostgreSQL or
MySQL also pass `--maintenance-config /private/maintenance.json` containing
the CA database configuration for a separate maintenance login,
`--maintenance-principal LOGIN` and one `--writer-principal LOGIN` per
excluded writer. The inventory must be complete. The maintenance connection
must target the selected authority. Suspension, missing or conflicting
metadata and unavailable exclusive access prevent a verified result. The
command changes no application records and performs no repairs. Embedded
engines may maintain their own files while opening or closing a store.

On exit 0 stdout contains JSON, compact with `--json`. `capacity`, `perAccount`
and `maxStoredOrderBytes` are configured limits. `used` counts distinct
charged orders, `active` counts occupied slots. `reserved`, `engaged`, `signed`,
`stored` and `retainedIncidents` count finalization traces. An incident may
still hold an active slot. Do not sum these counters. `sqlQuarantined`
indicates a persisted SQL quarantine. When requested, `order` contains the
order and account statuses, the account's charged count and an optional
trace phase. Absence of a phase does not rule out issuance.

Errors exit 1 on stderr. `POP_REFUSED` means invalid configuration, permissions
or reference syntax. `POP_UNAVAILABLE` means the store or requested record
could not be verified, including a foreign provisioner. `POP_OUTPUT` means
the report could not be written. Discard any incomplete output. Never infer
that an uncertain operation failed or replay it from these diagnostics.

## Certificate group records

The prepared issuer registry owns group state separately from the local
authority database. Keep both stores and the issuer configuration together
when taking a maintenance snapshot. The authority UUID identifies the
protected default. Group names are administrative labels. Renaming one
does not rewrite a leaf, key, path or CRL. Named groups must be initialized
before use.

The registry stores the immutable initial assignment beside the verified
issuance receipt. Current membership is reconstructed by looking up the
certificate DER fingerprint in approved movement manifests. The latest
applicable move wins. A new compliant key may return to its lineage's
original group. That decision belongs to the successor's receipt, while
the old certificate retains its own state. Only historical data without an
explicit group can use the historical projection described in
[issuer conversion](issuer-conversion.md#opening-existing-issuer-data).
There is no facility to regenerate a lost registry from the leaf database.

An individual value is bounded to 2 MiB. The ordered object pages, manifest,
count and digest must agree before an approval can take effect. Small existing
records retain their original encoding. Published pages are immutable.
A staged object does not become authoritative just because bytes exist on
disk. Use the supported backup and restore operations, never a partial copy
of a live store. The offline check verifies the movement sequence, initial
assignments, approvals, active catalog and issued count. An inconsistent
snapshot must be replaced by a verified one. Restore the associated key
material and revocation publication state separately.

Each issuance adds a receipt and an index entry without appending the
certificate to a policy. Inventory is a scan of the relevant receipts.
Checking a history or validating a backup also reads prior revisions.
Size transaction budgets and offline storage for the actual population.
