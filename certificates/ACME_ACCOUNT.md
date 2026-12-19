# ACME account updates

The classical and MTC ACME account endpoint accepts RFC 8555 signed
POST-as-GET, contact updates and deactivation. The account URL and account
key identify the account; the server checks both before applying a change.

An update body with `{"contact":["mailto:admin@example.org"]}` replaces
the contact list. `{"contact":[]}` clears it. Omitting `contact` leaves
contacts unchanged. A contact update and `{"status":"deactivated"}` are
separate operations; a request containing both is refused. A deactivated
account cannot continue issuing orders.

Account update bodies are limited to 1 MiB. The server refuses duplicate
JSON fields, case aliases of `contact` or `status`, null for either known
field, and an empty explicit status. Unknown fields are ignored as required
by RFC 8555. Malformed updates return an ACME `malformed` problem; storage
failures return a server error without reporting the update as successful.

The ACME client API in [ACME_CLIENT.md](ACME_CLIENT.md) documents explicit
account update and deactivation calls and their uncertain-result behavior.

An account may also deactivate an individual authorization under RFC 8555
§7.5.2. This removes that authorization from the valid-name lookup used by
ML-KEM certificate revocation. Other valid authorizations for the same
account, DNS or IP identifier, and wildcard status remain eligible until
their own expiry or deactivation. The server checks the selected
authorization's stored status, name, account and expiry at lookup; an index
entry alone does not grant revocation rights. A storage or index inconsistency
refuses the lookup and requires operator diagnosis.

This lookup uses the authorization index created with a fresh authority
database. Development databases written with an earlier, unpublished index
format are not migrated; recreate them before serving ACME.
