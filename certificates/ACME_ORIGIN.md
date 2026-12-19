# Public ACME origin

Set `acmePublicURL` to the exact HTTPS origin that clients use for ACME
requests. It is separate from `acmeAddress`, the local listen address.

Accepted forms include `https://ca.example.test`,
`https://ca.example.test:9443`, `https://127.0.0.1:9443`, and
`https://[::1]:9443`. Internationalized names must be supplied as ASCII
Punycode, for example `https://xn--bcher-kva.example`.

The origin has no path, query, fragment or user information. Its host must be
a valid ASCII DNS name or IP address. A port, when present, must contain a
number from 1 through 65535 other than the default HTTPS port 443, without
leading zeros. DNS names must be lowercase without a final dot; IP addresses
must use their canonical spelling. A numeric or `0x` hexadecimal final DNS
label, percent-encoded or Unicode host, and explicitly empty port are rejected
at startup. This avoids links whose host
changes when a client converts it for DNS, TLS or HTTP; configure proxies to
preserve the selected public authority in requests.

ACME links use this origin. Clients sign the URL they request in the protected
JWS `url` header; a different URL is rejected. The server still checks the
HTTP request authority on the ACME listener.
