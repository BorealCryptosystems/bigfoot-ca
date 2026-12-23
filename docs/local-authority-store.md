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
* An MTC authority needs its configured trust identities and separate,
  reserved stores. Follow the [MTC procedure](../certificates/mtc/README.md).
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
an explicit authority ID. MTC uses its own trust and store bindings. Changing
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
