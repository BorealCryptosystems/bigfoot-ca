<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# Observing X.509 operations from a registration authority

Bigfoot CA 0.4.0 includes this opt-in API. A registration authority (RA) submits one decision, then reads its outcome even if it never received the response. The RA must persist a unique association between its business decision and a random operation ID **before** sending. Mark the decision submitted before entering the transport. Disable redirects, automatic retries and proxy replay. Never submit a second POST or assign a new ID to an uncertain decision.

## Certificate groups and revocation lists

The managed RA profile keeps its fixed issuer and its authenticated
provisioner binding. The server resolves group membership when binding
the RA operation and checks the active rules again at issuance. A group
policy cannot select another RA signing path or expand the provisioner's
rights. The RA request format has no caller-selected group field.
After losing a response, observe the original operation even if a policy
has changed in the meantime.

A restriction on signing a new CRL can delay publication without blocking
the durable revocation decision. For a shared list, the signer must pass
the applicable restrictions for every group represented by an issued
certificate in that scope. A group-specific exception does not authorize
the same signature on behalf of the other groups. Existing published
lists retain their own coverage and validity. Verify the receipt's
publication status and the signed list independently. If signing is
blocked, restore an authorized publication path before the current list
expires. Do not submit the revocation again.

## Preparing a stopped authority

The RA profile is `classic`. Only RSA, ECDSA and Ed25519 signing requests are accepted. Use the separate ACME enrollment flow for KEM keys.

Use a classical local SoftCAS with a local issuer, a static configuration, a canonical nonzero UUID in `authority.authorityId`, no administrative or linked authority, and an initialized bbolt, PostgreSQL or MySQL store. Set the UUID before the first initialization. See [local initialization](local-authority-store.md) for bbolt and [SQL initialization](../certificates/SQL.md) for external engines. Start the authority without RA first and enroll separate operator-controlled mTLS identities through the ordinary CA. The exact DER of each client must be in this authority's certificate registry. Stop every writer. Restrict the CA configuration, database and witness directories to the operating identity. Keep the entire path under operator control. Use a dedicated private directory on an independent durable volume for the witness. A second pathname on the same restored volume cannot detect common rollback.

Configure the top-level `raOperations` object. The following is a shape example. Replace the placeholders with public values. Size the quotas and clock bounds for the deployment. All limits are mandatory.

```json
{
  "raOperations": {
    "origin": "https://ca.example.org",
    "witness": "/srv/ca-continuity/authority.db",
    "provisioner": "registration",
    "key": {
      "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
      "kid": "registration-verifier", "x": "<public-coordinate>"
    },
    "maxOperations": 100000,
    "maxConcurrent": 16,
    "maxTokenSeconds": 90,
    "maxClockSkewSeconds": 5,
    "grants": [
      {
        "peerSHA256": "<writer-leaf-fingerprint>", "owner": "site-a",
        "module": "gateway", "actions": ["ISSUE","REPLACE","REKEY","REVOKE"]
      },
      {
        "peerSHA256": "<reader-leaf-fingerprint>", "owner": "site-a",
        "module": "gateway", "actions": ["READ"]
      }
    ]
  }
}
```

Fingerprints are SHA-256 of the exact DER, encoded as unpadded base64url. Keep the signing key at the RA. Only a verification JWK for Ed25519/EdDSA, P-256/ES256 or RSA/RS256 (2048 to 8192 bits) is accepted. Never reuse its key or name on the historical API. Grants bind the leaf fingerprint to one owner, a module and explicit actions. Use a second grant with the same owner during credential rotation. Restart after changing grants. Revocation is checked on each request including reused TLS connections. Keep the same authority UUID, provisioner ID, owner and module across rotations.

The listener must verify presented client certificates. Optional client authentication on the API listener is sufficient for the service to enforce mTLS on the three operations. No change to the ACME listener is needed. The limits are 1–10,000,000 lifetime reservations, 1–256 concurrent requests, 1–3600 seconds of token lifetime and a clock difference of at least one second and at most the token lifetime. Use synchronized trusted clocks. Monitor remaining operations, storage headroom and clock drift. The witness and primary retain decisions indefinitely. Do not delete markers or restore both from an old snapshot.

Run once with the service stopped and the same OS identity and working directory as the service. Supply an absolute, owner-only configuration path. The existing classic role and a new witness are required.

```sh
bigfoot-ca ra-init /etc/bigfoot-ca/config/ca.json
```

Restart normally. Initialization is a one-way transition. A missing or inconsistent witness, an old writer, a mismatched authority or a configuration omitting RA after activation must fail closed. Preserve the primary store, the independent witness and the configuration together. Use the primary SQL endpoint and a single writer installation. Never start a clone with a copied witness. Reconcile divergent backups offline before restoring write access. A failure during activation requires inspection of both stores. Do not recreate the witness by deleting a file.

### Clock checks during reservation

The validity interval includes its start and excludes its end. The CA checks it again after acquiring the transaction locks. For SQL, it samples its clock immediately before and after reading the database clock. Both samples and the database time must be valid. The server time must be within `maxClockSkewSeconds` of both samples. Lock wait time does not count as clock drift. A slow clock query, a backwards local clock step during that query or expiry before reservation can therefore prevent a reservation. Synchronize and monitor both systems. bbolt uses the local clock inside its write transaction.

## Optional authorization before signing

Omit `raOperations.authorizationWebhook` to keep all decisions local. To require a second decision for ISSUE, REPLACE and REKEY, set this object inside `raOperations`.

```json
{
  "authorizationWebhook": {
    "url": "https://policy.example.org/authorize",
    "rootDER": "<base64url of the self-signed CA certificate DER, without padding>",
    "timeoutSeconds": 5
  }
}
```

The fixed URL must include a path and exclude credentials, escapes, query and fragment. Use a dedicated server trust root. The CA checks the server name and chain using only that root over TLS 1.3. Protect the receiver on a restricted network. This channel authenticates the server only. Keep the decision free of external side effects and protect its logs. The timeout covers the full exchange and must be an integer from 1 through 60 seconds.

After reservation and local certificate checks, before signature engagement, the CA sends one HTTPS POST with `Content-Type: application/json`. The eleven strings are `operationID`, `requestSHA256`, `authority`, `owner`, `module`, `provisioner`, `action`, `profile`, `issuerSHA256`, `csrSHA256` and `approvalSHA256`. The last digest binds the local policy and proposed certificate properties. Treat it as opaque. No token, CSR, template, client credential or private key is sent. No proxy, redirection, automatic retry, background call, revocation call or read-time call is used.

Return HTTP 200 with exactly one `Content-Type: application/json`, no content encoding or trailers and a body of at most 1,024 bytes. Echo the two exact request bindings and return a boolean decision.

```json
{"operationID":"<received ID>","requestSHA256":"<received digest>","allow":true}
```

Any other response, denial or timeout prevents signature engagement. Observe the operation to learn whether the rejection was durably recorded. A crash during authorization can leave PENDING. A receiver may have processed the request even if the CA saw no reply. REJECTED establishes the absence of the PKI effect only. Never retry the webhook to reconcile an interrupted request.

## Submitting and observing

Only the API HTTPS listener serves these versioned paths. All calls require a verified client certificate and exactly one of each header below. No URL arguments or redirections are allowed.

| Header | Value |
|---|---|
| `Bigfoot-Operation-ID` | 32 random bytes, unpadded base64url |
| `Bigfoot-Provisioner-ID` | Dedicated provisioner name |
| `Bigfoot-Request-SHA256` | Bound request digest, unpadded base64url |

POST requires `Content-Type: application/json` and one `Authorization: Bearer <compact-JWS>`. The protected header contains exactly `alg`, `kid`, and `typ` equal to `JWT`. Use claims `iss` (provisioner), `sub`, `aud` (single-element array containing origin plus the exact route), integer Unix seconds `iat`, `nbf`, `exp`, unique `jti`, `owner`, `operationID` and `requestSHA256`. The last two match the headers. Require iat ≤ nbf ≤ current time < exp. Signing also requires `sans`, a nonempty array of names, and `cnf` containing `x5rt#S256`, the CSR DER fingerprint. The subject and SANs must match the authorized identity. Revocation uses the decimal serial as subject and omits both extra claims. Maximum token size is 16,384 bytes. Maximum JSON body size is 65,536 bytes. Unknown, duplicated or incorrectly cased names are refused.

| Operation | Request | Committed result |
|---|---|---|
| POST `/1.0/ra/sign` | `action` = ISSUE, REPLACE or REKEY, `module`, `csr` (PKCS #10 DER, unpadded base64url, up to 32 KiB), optional `notBefore` and `notAfter` as whole UTC seconds with Z | 201 ISSUED |
| POST `/1.0/ra/revoke` | `action` = REVOKE, `module`, `serial`, `previousSHA256`, `passive` = true, optional integer `reasonCode` (0–6, 9, 10) | 200 REVOKED |
| GET `/1.0/ra/operations` | Headers only, no body, bearer token or content type | 200 receipt or 404 UNKNOWN |

REPLACE and REKEY also require `serial` and `previousSHA256` for a previously journaled leaf of the same authority, issuer, owner, module, provisioner and profile. Use a canonical positive decimal serial (at most 159 bits). REPLACE retains the public key. REKEY requires a different key. Preserve the original names. Neither operation revokes the old leaf. Revocation requires its own operation ID. Unjournaled historical leaves cannot be imported by supplying their serial.

Use [Scope.Digest](../certificates/ra/contract.go) before building the token. Version 1 prefixes every field with its unsigned 32-bit big-endian byte count. Text is UTF-8. An optional field contains one zero byte if absent, or one byte of value 1 followed by the value. In order, encode `bigfoot-ra-v1`, authority UUID, owner, module, binary operation ID, provisioner, action, profile `classic`, issuer DER hash and optional previous DER hash. For replacement or rekey add the previous serial. Signing then adds the binary CSR hash, optional validity strings and absent template data. Revocation adds the serial, byte 1, decimal reason and binary SHA-256 of the empty reason text. Hash the resulting bytes using SHA-256.

### Trace identifiers

Each dedicated RA request receives a fresh server-generated trace identifier. Use the operation ID and digest for recovery. Keep credentials and business identifiers out of tracing headers, URLs, user agents and referrers. On all HTTP routes the request ID middleware ignores a legacy `logger.traceHeader` pointing to Authorization, Proxy-Authorization, Cookie, Set-Cookie, X-Api-Key or the three Bigfoot operation headers. It neither reads nor populates those fields for tracing. Use a dedicated header for correlation.

## Interpreting the receipt

The Go SDK provides [Submitter.Submit](../certificates/ra/submit.go). Construct
`ra.Submitter` with the exact HTTPS origin, the sole trusted root, the dedicated
writer TLS credential and the independently approved `ExpectedSubjectDER` when
defaults change the subject. Keep these immutable during the call. Pass the
context, typed `Scope`, operation ID, typed `Request` and compact JWS without a
Bearer prefix. Supply the token from protected memory, never in a URL or log.
The SDK selects the route from the action, sends at most one POST with a
15-second budget (shorten it with the context) and verifies the resulting
receipt. It uses no proxy, redirect, retry or fallback. `ErrNotSubmitted`
signals a local preflight refusal. `ErrSubmissionUnknown` covers every
unverified outcome after dispatch, including a non-success HTTP status or an
invalid receipt. Retain the original intention and observe it using a separate
reader credential. The SDK does not persist intentions on the caller's behalf.

Use [Observer.Observe](../certificates/ra/client.go) with the exact origin, pinned root, reader credential, original scope, ID and request. Retain the prior verified receipt and supply it on subsequent reads. If authority defaults enrich the subject, set `ExpectedSubjectDER` from the independently approved subject. Do not copy this value from the response. Check current validity and revocation separately before using a certificate.

All receipts include the version, revision, operation ID, request digest, authority, owner, provisioner, profile, issuer fingerprint, module, action and state. Issuance returns the CSR hash, serial, leaf hash, ordered base64url DER chain and recorded time. The issuance receipt remains immutable after revocation. A revocation returns the serial, leaf hash, recorded time, reason code and a separate observation of the existing CRL. Compare number, DER hash and times with the signed CRL served at `/1.0/crl`. Only LISTED establishes inclusion in the observed current list. DISABLED, UNAVAILABLE, STALE and NOT_LISTED leave the durable revocation intact. GET never regenerates the CRL.

PENDING is unresolved. An interruption after signature engagement can leave it unresolved indefinitely. UNKNOWN, transport failure, HTTP 400, 403, 404, 405, 409 or 503 never authorize resubmission. A 409 indicates a conflict. A 503 may follow a committed effect. Preserve the original intent and investigate. Only REJECTED proves that this operation can no longer produce a PKI effect. A subsequent decision must be independently authorized.

On a managed issuer, startup reconciles the journal against the original issuer registry. A reservation with no possible signing departure becomes REJECTED with NOT_SIGNED. This requires an atomic registry closure that also prevents a late departure. Once dispatch may have occurred, an operation without a verified result stays PENDING. A persisted result is recovered from its original issuer even after changing the default issuer.

A rejected revocation carries the requested serial, leaf hash and reason. NOT_APPLIED means this exact mandate has been durably closed before registration. DECISION_CONFLICT means an immutable other decision already exists. Neither proves that the certificate is currently unrevoked. NOT_APPLIED permits an independently authorized new decision while preserving the original receipt. With DECISION_CONFLICT, the existing durable revocation decision remains authoritative and prevents another revocation of the same certificate. CRL publication and repair remain separate operator actions.

With writers stopped, the authorized operator can permanently close an unengaged first-revision reservation using the exact original owner and request digest.

```sh
bigfoot-ca ra-close /etc/bigfoot-ca/config/ca.json \
  "${OPERATION_ID:?}" "${OPERATION_OWNER:?}" "${REQUEST_SHA256:?}"
```

An engaged or terminal record cannot be closed by this command. Confirm the result by authenticated observation after restart. Do not log bearer tokens, private keys, request bodies or client credentials in intermediaries. The witness contains only continuity and binding data. The primary contains public certificates and attribution, so restrict access and backups accordingly.
