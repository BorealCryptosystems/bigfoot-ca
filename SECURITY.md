# Security policy

Report suspected vulnerabilities in Bigfoot CA privately to
**security@borealcryptosystems.com**. Do not open a public issue or pull request
containing exploit details, private keys, credentials, certificates with
sensitive identities, or production configuration.

Include the affected commit or version, component, deployment context,
reproduction steps, expected and observed behavior, and potential impact.
Send a minimal reproducer with synthetic credentials where possible. If a
secret may have been exposed, rotate it through your own incident process;
do not send the secret to the project.

The maintainers will assess reports privately and coordinate any public
advisory and fix with the reporter. This document does not promise a response
time or a support period for a version. This policy does not define a list of
supported versions and configurations. Consult the release-specific
qualification record for the scope of any published build. The source tree
and experimental protocols alone must not be treated as a qualified
production distribution.

Reports may concern the CA, CLI, cryptographic libraries, ACME and SSH
protocols, SQL and embedded storage, packages, Docker images, or included
third-party source. Please report a suspected vulnerability in an included
component here as well, identifying the upstream project if known; the
maintainers will investigate its effect on Bigfoot CA and coordinate with
upstream as appropriate. Merkle Tree Certificates, LDP, and ACME proof of
possession are experimental and remain in scope for private reports.

For ordinary defects and feature requests, use the
[Bigfoot CA issue tracker](https://github.com/BorealCryptosystems/bigfoot-ca/issues).
