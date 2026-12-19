# ACME External Account Binding administration

The classical CA exposes EAB administration under `/admin/acme/eab` when
the administration API is enabled and the selected ACME provisioner has
`requireEAB` enabled. The MTC CA role has no administration API or EAB key
provisioning. Existing admin authentication applies to every route. An
ordinary administrator can manage only the provisioner named by their admin
record; a super administrator can manage any configured ACME provisioner.

| Method and path | Request | Response |
| --- | --- | --- |
| `POST /admin/acme/eab/{provisionerName}` | JSON `{"reference":"optional-name"}`, at most 2 KiB. | `201`, EAB key including the 32-byte HMAC secret encoded as JSON base64. |
| `GET /admin/acme/eab/{provisionerName}/{reference}` | No body. | `200`, one key without HMAC secret. |
| `GET /admin/acme/eab/{provisionerName}?cursor=...&limit=...` | Optional cursor and page size. | `200`, `eaks` and `nextCursor`, without HMAC secrets. |
| `DELETE /admin/acme/eab/{provisionerName}/{id}` | No body. | `200`, `{"status":"ok"}`; a missing or foreign key returns `404`. |

The creation response is the only way to obtain the HMAC secret. Store it in
the intended secret manager before using it for ACME account registration.
Responses carry `Cache-Control: no-store`. A lost creation response cannot
be replayed to recover the secret: inspect the key by reference or in the
list, delete the unusable key, then create a new one. A reference may be empty
for an unnamed key, but a stable reference makes recovery and cleanup easier.

The reference is at most 256 bytes and, when nonempty, the provisioner ID,
two-byte version and length prefix, and reference together must fit the
255-byte SQL index key. A list
defaults to 16 keys per page and accepts at most 32. The cursor is an opaque
key ID of at most 255 bytes; use the returned `nextCursor` to continue.
The provisioner's encoded key index is limited to 65,535 bytes across SQL
backends; creation refuses a new key before writing if that cap is reached.
An index larger than the creation cap remains readable up to 1 MiB and can
be reduced by deleting keys; creation stays refused until it fits the cap.
Each persisted EAB key JSON value is limited to 65,535 bytes on every store.
The bound account and policy updates enforce this limit on the encoded value.
The provisioner index and selected key rows together have a 2 MiB stored
value budget per page. A page can contain fewer than the requested keys and
still return `nextCursor`; continue until that cursor is empty.
The exported Go list API requires a positive limit; it never returns all keys
for a zero or negative limit. An oversized key row is refused without
truncation and requires explicit offline diagnosis and repair.
ACME EAB policy input is limited to 1 MiB before parsing; the final encoded
key row must still fit 65,535 bytes. An oversized policy update is refused
without changing the stored key.
Malformed JSON, trailing data, oversized bodies, invalid pagination and
duplicate references are refused. A storage failure during creation or
deletion can leave the result uncertain; inspect the durable key before
retrying. Deleting a bound EAB key makes an account requiring EAB unable to
create new orders. It does not revoke certificates already issued.
