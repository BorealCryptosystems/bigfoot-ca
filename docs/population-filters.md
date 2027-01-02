# Selecting issued certificates

Use these selectors in the [population administration commands](population-administration.md). They refer to verified local certificate receipts in the authenticated authority. A pending request, an uncertain result and an imported certificate are outside this inventory. A search result says nothing about a caller's right to change the certificate.

## Exact selection

Use **one** of the following options. An unfiltered search scans the readable population. A move requires an explicit selector.

| Option | Meaning |
| --- | --- |
| `--thumbprint "$SHA256"` | SHA-256 of the complete certificate DER, 64 hexadecimal digits without separators. A public key hash, plan fingerprint or PEM file digest does not identify the certificate. |
| `--input members.csv` | One fingerprint per CSV record. The optional first record is exactly `thumbprint`. No whitespace trimming. Quoted fields and CRLF records are accepted. |
| `--filter 'group = "remediation" AND family = "ECDSA"'` | A typed expression evaluated at the reference instant. For a preview of a change, the authority fixes that instant. |

The JSON request uses `select.thumbprint`, `select.csv` (file contents) or `select.expression`. The service reports unique matches, duplicates, unknown fingerprints and invalid line numbers under `selection`. Duplicate inputs produce a single member. Unknown includes certificates outside the selected group or authority. Malformed CSV can invalidate the request before individual rows are available. When an exact list is incomplete, inspection can report the errors but withholds the partial result. Resolve all errors before preparing a plan.

## Expression language

Use uppercase `NOT`, `AND`, `OR`, in that precedence order, or parenthesize. String values are double-quoted JSON strings. Numeric literals are nonnegative decimal integers. String comparisons take `=` or `!=`. Numbers and instants also support `<`, `<=`, `>` and `>=`. Use RFC 3339 instants with an explicit offset and whole seconds. The parser limits each expression to 8,192 bytes, 256 tokens and 24 nested parsing levels.

For a list such as the DNS names, equality means any element matches and inequality means no element matches. A missing value is unknown. Inverting an unknown comparison still gives unknown. Only a definite true selects a certificate. For example, `NOT bits >= 2048` does not select an ECDSA key whose RSA modulus size is unknown. A definite true alternative in an `OR` can still select it.

| Field | Value and comparison |
| --- | --- |
| `thumbprint` | Certificate SHA-256 in hex, case-insensitive. |
| `serial` | Exact issuer identifier or generation UUID, colon and positive serial in decimal without leading zeros. An ambiguous qualified serial fails selection. |
| `group`, `origin`, `returnOrigin` | Current group, original assignment for this certificate, and lineage return destination. Use canonical UUIDs or exact current names. |
| `authority`, `issuer`, `generation`, `path`, `provisioner`, `protocol` | Exact receipt identifiers. Protocol is `native`, `acme` or `ra`. |
| `family`, `profile`, `curve`, `bits`, `component` | Subject key family, exact profile, named curve, RSA modulus bits and composite component profile. Examples include `"ECDSA"`, `"ECDSA-P256"`, `"P-256"`, `2048`, `"ML-DSA-65"`. |
| `signature`, `hash` | Certificate signature algorithm or signer profile, and known digest, e.g. `"ECDSA-SHA256"` and `"SHA-256"`. |
| `subject`, `cn` | Exact subject string as formatted by Go's X.509 parser, or exact common name. |
| `dns`, `email`, `uri`, `ip` | Typed SAN. DNS and mail domain names ignore case and a final dot. Mail local parts are exact. URI scheme and host ignore case, path and query retain case. IP addresses use parsed value equality, including IPv4-mapped IPv6. No wildcard expansion or DNS lookup. |
| `ku`, `eku`, `policy` | Key usage such as `"digitalSignature"`, EKU such as `"serverAuth"` or a custom EKU OID, and dotted certificate policy OID. |
| `issued`, `notBefore`, `expires`, `remainingSeconds` | Recorded issuance instant, certificate validity bounds and seconds to expiration. Backdating does not replace an unavailable issuance time. |
| `status` | `"valid"`, `"future"`, `"expired"` or `"revoked"`. The observed revocation overrides the computed validity state. |
| `restriction`, `exception` | Identifier of a matching active exposure or exception. Applicability still depends on the proposed operation. |
| `conforms` | `"true"` or `"false"` for the current profile, issuer and validity under the group's issue window. Unknown for missing policy, missing evidence or a nonvalid leaf. |

The following are expressions, independent of the shell used to invoke the CLI.

```text
group = "alpha" AND (bits >= 2048 OR family = "ECDSA") AND NOT status = "revoked"
profile = "ECDSA-P256" AND curve = "P-256" AND signature = "ECDSA-SHA256" AND hash = "SHA-256"
notBefore < "2026-01-01T00:00:00Z" AND remainingSeconds > 60
email = "Owner@example.test" AND ku = "digitalSignature" AND eku = "serverAuth"
restriction = "subject-p256"
```

A filter can locate personal data. Prefer a fingerprint to a name in shell history. Protect the CSV, administration output and any tickets containing them. A match never revives a revoked or expired certificate, and moving an entry leaves the existing DER and revocation obligations unchanged.
