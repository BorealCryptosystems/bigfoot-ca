# ACME CAA checking

CAA checking is opt in for ACME provisioners. An empty or absent
`caaIdentities` list preserves private PKI behavior and sends no CAA DNS
queries. A nonempty list requires `caaResolver` in the CA configuration.
The resolver must be an explicit numeric IP address and port, for example
`"[2001:db8::53]:53"` or `"192.0.2.53:53"`. The CA rejects startup,
reload, and an admin provisioner update that would enable checking without
a resolver.

When enabled, every DNS identifier in an ACME certificate order is checked
before signing, including wildcard identifiers and renewals. The CA follows
CAA aliases and searches parent names for the relevant record set. An
applicable `issue` or `issuewild` record must authorize one of the
provisioner's identities. An unknown critical tag, incompatible issuer,
DNS error, malformed response, timeout, or alias loop refuses issuance with
the ACME `caa` error. No applicable CAA record permits issuance subject to
the other ACME checks. Non-DNS identifiers do not trigger CAA queries.
An NXDOMAIN response that also contains a CAA record for the queried name
is contradictory and is refused as indeterminate.
CAA property tags must be nonempty ASCII letters or digits; a malformed tag
is refused even if it would otherwise be an unknown noncritical property.
The issuer name in an applicable `issue` or `issuewild` value must follow the
RFC 8659 letter-digit-hyphen label grammar. Only spaces and horizontal tabs
are allowed around it; a malformed value grants no authorization. Configured
`caaIdentities` use the same name grammar, with an optional final dot.

The current checker does not implement RFC 8657 `accounturi` or
`validationmethods` parameters. It refuses nonempty issuer parameters in
any record of the applicable `issue` or `issuewild` property, even when
another record in the same set authorizes issuance. This is Bigfoot CA's
policy for unsupported parameters. An empty parameter separator is permitted
by RFC 8659; `issuewild` takes precedence over `issue` for wildcard names.
An operator using those parameters must account for this refusal before
enabling CAA. The CA sends UDP queries to the configured resolver, retries
truncated responses over TCP, and bounds the total DNS time for each order
finalization to ten seconds, as well as aliases and DNS checks per name.
The CA does not itself validate DNSSEC; choose and operate a
resolver according to the deployment's DNS trust policy.

The resolver address is a CA wide setting. The issuer identities are
provisioner settings. Changing either changes issuance policy, including
for already authorized ACME accounts. Emptying `caaIdentities` disables
CAA checks for that provisioner and should be treated as a security policy
change. A CAA denial does not revoke existing certificates.
