# HTTP clients for Bigfoot CA 0.4.0

Update clients based on 0.3.1 to use the paths below. The classic API
accepts both the unprefixed paths and their `/1.0` forms. This guide
covers client changes only. The server requires a fresh
[storage baseline](local-authority-store.md).

## Removed paths

| Method | Removed path | Use instead |
| --- | --- | --- |
| POST | `/re-sign` | `/renew` |
| POST | `/sign-ssh` | `/ssh/sign` |
| GET | `/ssh/get-hosts` | `/ssh/hosts` |

Removed paths return 404 without redirection. Update routing rules and generate
credentials and proofs for the current operation and audience. Never repeat a
signing request merely because its response was lost. The MTC role continues
to exclude these classic operations.

## SSH configuration

Send a single JSON object to `POST /ssh/config`, `POST /ssh/config/user` or
`POST /ssh/config/host`. The path selects the template family when the body
omits `type`. On the unsuffixed route, omitting `type` or sending an empty
string selects `user`. If supplied alongside a path selector, `type` must match
it exactly. Unknown, contradictory, repeated or null selectors return 400.
The body limit is 36 MiB. Supply all variables required by the configured
templates in the string map `data`. For example, a host template requiring
local certificate and key paths can use this body on `/ssh/config/host`.

```json
{"data":{"Certificate":"/etc/ssh/host-cert.pub","Key":"/etc/ssh/host"}}
```

Send paths only, never private key contents. Check the returned
`hostTemplates` or `userTemplates` before writing local files.

## Trust collections

Expect 200 instead of 201 on GET and HEAD for `/roots`, `/intermediates`
and `/federation` in both classic and MTC roles. JSON certificate collections
are unchanged. HEAD has no response body.

## SCEP

Use a single `operation` query parameter. GET supports `GetCACaps`,
`GetCACert` and `PKIOperation`. For `PKIOperation` send one percent-encoded
standard Base64 `message` on GET or a binary body on POST. Do not append
`message` to POST. The decoded limit is 2 MiB. HTTP servers and proxies can
enforce lower request-target limits, so prefer POST for large requests.

| HTTP status | Meaning |
| --- | --- |
| 400 | Invalid operation, ambiguous input, malformed or unreadable PKI message |
| 404 | Unknown provisioner or provisioner without SCEP |
| 413 | PKI payload exceeds the handler limit |
| 500 | Service failure, including a missing decryption identity |

A 400 on an unreadable envelope does not identify whether decryption or
inner decoding failed. Check the service and key provider if previously
valid requests start failing. For a signed SCEP reply, HTTP 200 also covers
a rejected challenge. Verify the responder signature, transaction ID,
recipient nonce and PKI status before accepting a certificate.

## Administrative credentials and mutations

Use a dedicated administrator certificate and key for the administrative API.
For example, read the issuance policy attached to an ACME account binding
by its reference or by its key ID. Provide exactly one selector.

```sh
bigfoot ca policy acme view --provisioner enrollment \
  --eab-key-reference gateway --ca-url https://ca.example.org \
  --root service-root.pem --admin-cert admin.crt --admin-key admin.key \
  --admin-password-file /private/admin.pass
```

For the same administrator flags, `ca policy authority view` selects the
whole CA and `ca policy provisioner view --provisioner enrollment` selects
one provisioner. With local administration, authority policy changes and
scoped policy access require a super administrator. Scoped policies require
exclusive administration storage. Binding key administration is restricted
to a super administrator or an administrator of that provisioner. Save the
one-time HMAC key from creation securely. Neither list nor reference reads
return it. Remove bindings before disabling the requirement on a provisioner.

For `PUT /admin/provisioners/{name}/webhooks/{webhookName}` the JSON name
must match the last path segment. A mismatch returns 400 without updating
any webhook. Keep the generated signing secret from creation in protected
storage and use a fixed HTTPS receiver without URL credentials. An update
preserves the secret and omits it from the update response.

The administrative SDK refuses redirects. A configured read retry signs a
fresh proof. POST, PUT, PATCH and DELETE are never retried by the SDK, even
with a retry callback. After interruption read the affected resource and
verify its state before deciding what to do. A lost creation response may
require replacing the credential if its secret cannot be recovered.
