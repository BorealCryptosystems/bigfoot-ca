# Name policies for local administration

Use these routes with a standalone CA running the administration API and
an exclusively owned bbolt, Badger or [SQL store](#exclusive-sql-administration).
Authenticate every
request with an administrative proof for the target URL. The scoped routes
require a `SUPER_ADMIN`. Local authority policy changes also require this
role. An authenticated administrator can still read the authority policy.

| Resource | Meaning |
|---|---|
| `/admin/policy` | Dynamic authority rules |
| `/admin/provisioners/{provisionerName}/policy` | Rules for one provisioner |
| `/admin/acme/policy/{provisionerName}/key/{keyID}` | Rules for one external account key |
| `/admin/acme/policy/{provisionerName}/reference/{reference}` | The same key selected by its unique reference in that provisioner |

For each resource, `POST` creates the policy (201), `GET` reads it (200),
`PUT` replaces its complete contents (200) and `DELETE` removes it (200).
A deletion returns `{"status":"ok"}`. The other operations return the
policy. These endpoints never return an EAB secret. Provide a single
selector as a URL path segment. The storage limit is 255 bytes for a key
ID, or 255 bytes including the encoded provisioner ID and two prefix bytes
for a reference. The key must belong to the named ACME provisioner and
external account binding must be enabled.

## Policy data

Use the JSON encoding of the administration API's `Policy` message.
Scoped writes accept up to 1 MiB of request data. An EAB record including
the policy and binding metadata must fit in 65,535 stored bytes. Use at
least one allow or deny name rule. This example permits two DNS names and
excludes one IP network.

```json
{
  "x509": {
    "allow": { "dns": ["one.example.org", "two.example.org"] },
    "deny": { "ips": ["192.0.2.0/24"] },
    "allowWildcardNames": false
  }
}
```

EAB policies support X.509 DNS names, IP addresses and CIDRs. The
`allowWildcardNames` switch only controls literal wildcard names in an
active X.509 policy. Provisioner X.509 rules also support `commonNames`,
`emails` and `uris`. SSH host rules under `ssh.host.allow` and
`ssh.host.deny` accept `dns`, `ips` and `principals`. SSH user rules use
`ssh.user.allow` and `ssh.user.deny` with `emails` and `principals`.
ACME and SCEP provisioners accept X.509 rules only. AWS, Azure and Nebula
support host rules for SSH. SSHPOP lacks a provisioner name policy engine.
Empty SSH placeholders from clients are ignored for X.509-only provisioners.

## Enforcement, errors and upgrades

Every applicable layer must allow the request. The configured
`authority.policy` remains effective when administration is enabled. The
database authority policy adds restrictions. The provisioner and ACME
binding can each restrict the result further. An authority policy read
returns only the dynamic layer. Review the configuration file separately.
At ACME order creation and before finalizing an outstanding order, the
server evaluates the identifiers using the provisioner and the current
account binding. Policy edits do not revoke issued certificates or cancel
issuance already in progress. For a strict changeover, drain in-flight
issuance before making the edit.

Create a provisioner first and manage its policy through the dedicated
resource. Preserve the policy when editing other provisioner fields.
Disabling EAB on these local stores requires a super administrator and
an empty key list. Treat key deletion as a separate destructive operation
that can prevent an existing account from placing or finalizing orders.

Expect 400 for invalid rules, 401 for insufficient administrative rights,
404 for missing policies or unrelated keys, and 409 for duplicate creates,
conflicting edits or disabling EAB while keys remain. On a conflict,
retrieve the current resource and reconcile the intended changes. A
storage or capacity failure can return 500. Verify current state before
retrying a write with an unknown outcome. Scoped operations remain
unavailable (501) on linked deployments, SQL stores without exclusive
administration and unsupported provisioners. Linked authority administration is unchanged.

Before upgrading, review any file rules previously ignored by a locally
administered CA. Check that the intersection permits the required
administrator identities and service names. Back up the authority store
and configuration together. The local record now has an optional
`policy` field. Older servers can ignore or discard it. Never restart
an older server on a store that relies on these restrictions. Restore a
consistent backup and verify equivalent enforcement before resuming
issuance.

## Exclusive SQL administration

Provisioner and EAB policies require a single active CA for the lifetime
of its cached administrative resources. PostgreSQL and MySQL support this
mode for a standalone classical CA. Merge these settings into the existing
`authority` object alongside its canonical `authorityId` and provisioners.

```json
{
  "enableAdmin": true,
  "exclusiveSQLAdmin": true
}
```

The default for `exclusiveSQLAdmin` is false. Linked, MTC and RA operations
configurations cannot use this setting. A CA configured for this mode opens
its own stores. Reserve one physical connection for the session lock in
addition to the ordinary connection pool. When `db.maxOpenConns` is nonzero,
set it to at least 2. Use a direct SQL endpoint with session affinity and
one authoritative database. Do not use transaction pooling, independent
writable replicas or manual updates to administration tables.

For a **new** store, set both options before the standard
[SQL initialization](SQL.md). Start the service with the same configuration.
The stored authority role rejects configurations that omit the option and
older servers that do not recognize it. A second server using the same
exclusive role cannot acquire the lock.

For an **existing** classical SQL authority, first back up the database and
configuration together. Stop all CA processes and native signing work.
Exclude every runtime writer, disable the service account and close its
sessions as described in [SQL storage behavior](SQL.md). Inspect the target
and check its SHA-256 digest independently. Set both options in the stopped
CA configuration, preserve the authority UUID, then run the following with
the separate initialization account and private configuration files.

```text
bigfoot-sql-init --config <ca.json> --init-db-config <init-db.json> \
  --store authority --enable-exclusive-admin --offline-confirmed \
  --init-principal <sql-account> --service-principal <runtime-sql-account> \
  --expected-target-sha256 <64-hex-characters>
```

This operation requires an initialized v3 classical role, complete EAB
index and idle, consistent ACME finalizer state. It rejects missing
coordination records, active owners and pending initialization. It creates
no tables and never resets an owner or generation. A store initialized
without the finalizer barrier must remain offline for inspection. Do not
manufacture the missing record. The upgrade only switches the role, in one
conditional transaction. Confirm its outcome before enabling the service
account. If the result is uncertain, inspect the role and service state
offline before any retry. Rollback requires restoring a consistent backup.

Each HTTP listener checks the held session. Policy evaluation checks it
again before authorizing work. Conditional writes through the authority
store verify the original lock and stored role in the same transaction.
A lost lock or an unconfirmed administration cache blocks the instance.
Requests then receive 503. Drain remaining operations, inspect uncertain
writes and restart the service to reacquire the lease and rebuild the
caches. Hot reload is unavailable in this mode. A lost response does not
justify repeating an issuance. Existing finalizer recovery requirements
still apply.
