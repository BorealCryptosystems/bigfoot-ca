# MySQL compare-and-swap result threat model

Version 1, 21 December 2026. Scope: the value returned by the MySQL
`CmpAndSwap` implementation when an absent-key precondition encounters an
existing key. The boolean result and stored value must remain unchanged.

## Method and sources

OWASP threat modeling and STRIDE are applied to the SQL transaction boundary.
The contracts are `database/database.go` (`DB.CmpAndSwap`), the shared
`nosql_test.go` sequence, MySQL and PostgreSQL implementations, and the real
MySQL 8.4.13 test failure on source `5ac5fdf781a1911e88b6315b0e0b2ce132f373c4`.
The MySQL result `RowsAffected=0` is observed for an existing row after
`INSERT ... ON DUPLICATE KEY UPDATE nvalue=nvalue`.

## Assets, actors and flow

The assets are the persisted key/value pair, the CAS success flag, and the
current value returned to a caller. An authorized caller can submit a key,
old value and replacement value. A concurrent authorized writer can change
the row. Neither actor is trusted to preserve a previously read value.
The caller crosses the database API boundary; the driver starts a SQL
transaction, performs conditional insert, and returns a result. The SQL
server is a real component, not a mock. The key and bucket are untrusted
inputs subject to existing validation and quoting.

## Threats, controls and evidence

| STRIDE threat | Likelihood / impact | Required control | Negative evidence |
| --- | --- | --- | --- |
| Tampering through a failed absent-key CAS | Medium / high | Keep the duplicate row unchanged and return `swapped=false`; read its value while the transaction holds the row lock. | Existing-key CAS with nil old value returns the existing bytes and false; a subsequent `Get` matches. |
| Repudiation or state confusion from a false current value | Medium / medium | Return the locked current row rather than nil after a duplicate. Do not infer success from a zero affected-row count. | Shared MySQL test checks the current value; PostgreSQL behavior is compared. |
| Information disclosure across keys or unbounded read | Low / high | Reuse `readForUpdate`, including its bucket/key binding and bounded comparison value limit; return errors rather than an unrelated value. | Existing key in the wrong bucket does not appear; oversized bounded value is refused by existing SQL tests. |
| Denial of service through racing or partial SQL failure | Medium / medium | Bound work by the existing operation context; roll back on error, commit only a successful swap. | Real SQL concurrent CAS and rollback tests remain successful. |

The repair does not change public schema, SQL credentials, transport, or the
success semantics. The caller may still receive a stale value after the
transaction ends; the returned bytes are a snapshot, not a lease. A new
authorization or write must recheck state. Real MySQL and PostgreSQL are
required to qualify their respective behavior. The inherited test's fixed
credentials require an isolated, unpublished test database; no such setting
is suitable as a production default.
