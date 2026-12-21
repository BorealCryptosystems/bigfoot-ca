# ACME order identifier threat model — version 1

Method: STRIDE and OWASP threat modelling of the ACME account, authorization, order, CSR, certificate issuer, and persistent V3 store. Source contracts: `api/order.go` (order creation), `order.go` (finalization and Wire subject), `issued_identifiers.go` (signed leaf validation), and `db/nosql/order_profile_go127_test.go` (real issuer and store fixture). The model applies to classic DNS, IP, permanent identifiers, and Wire user/device pairs.

Assets are the account binding, authorized identifiers, issuer key, signing intent, and published certificate. An ACME requester controls identifiers and the CSR and may submit conflicting, incomplete, duplicated, or mixed identifiers. The issuer and bbolt V3 store are trusted only after their own validation. Tests use local synthetic keys and identities; they do not claim external interoperability or cover webhooks.

| STRIDE threat | Required invariant and control | Evidence |
| --- | --- | --- |
| Spoofing or tampering of DNS/IP identity | Every requested identifier has a valid account-bound authorization, the CSR contains the exact names, and the signed leaf has only those SANs. | Real classic Authority and bbolt V3 issuance for IP alone and DNS+IP; exact SAN, issuer signature, account/order/certificate linkage; existing mismatch refusals. |
| Spoofing of permanent identity | A permanent identifier order contains only one identifier and the issued CN and permanent SAN match it. | Real issuance for permanent alone; DNS+permanent refusal with no publication; existing mismatched CN refusal. |
| Elevation through incomplete Wire identity | Exactly one WireUser and one WireDevice are required at creation and rechecked at finalization, with no other identifier. | User-only, device-only, duplicate and foreign identifier refusals; valid paired subject and existing real paired issuance. |
| Repudiation or false success from old test doubles | A mock store cannot stand in for a V3 signing intent or certificate publication. | Real bbolt V3 account, authorization, order, issuer, CSR signature, persisted certificate and linkage checks. |
| Information disclosure and resource abuse | Errors avoid secrets; validation rejects before signing where possible; post-sign validation failure cannot imply safe retry. | Explicit error types and persisted order state; no production secret, remote service or unbounded corpus in these tests. |

The test corpus is bounded to the listed identifier forms and Wire cardinalities. A signed-but-rejected classic order must not publish a certificate or be represented as safely retryable. The classic fixture uses an ECDSA issuer and `classic` profile; a cryptographic profile mismatch must fail rather than be treated as a valid identifier result. These tests do not establish the webhook failure path or full external-client compatibility. No residual risk is accepted by this model.
