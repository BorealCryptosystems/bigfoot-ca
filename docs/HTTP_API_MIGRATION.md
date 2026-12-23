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
