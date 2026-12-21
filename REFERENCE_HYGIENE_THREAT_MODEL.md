# Reference hygiene threat model, revision 1

Scope: development identifiers in tests, integration paths, examples, and
operator-facing test configuration, plus a read-only inventory of names,
services, local paths, and possible secrets in the distributed source tree.
Method: STRIDE across the repository-to-build boundary and OWASP controls for
secrets, untrusted configuration, and accidental information disclosure.
Sources are the repository at commit `1654ced` and the Go 1.27.5 module and
test contracts. This model precedes any identifier change.

Assets are stable public APIs, OIDs, JWT claim names, configuration formats,
test vectors, credentials, build provenance, and trust in the released source.
Actors are maintainers, downstream test runners, application operators, and
an attacker able to read a public release or supply environment variables and
configuration. The trust boundary crosses from development fixtures and
environment into tests, packages, examples, and runtime configuration.

| STRIDE threat | Required control | Negative evidence |
| --- | --- | --- |
| Tampering with protocol identity while removing a milestone label | Classify every match before editing; preserve OIDs, JWT/config keys, module versions, deterministic seeds, bytes of cryptographic vectors, and compatibility tests. | Diff and consumer search show no protocol or vector change; fixture hashes remain stable. |
| Information disclosure through an example or diagnostic | Search tracked source, examples, and package input for key material, tokens, credentials, local user paths, and non-test domains without printing secret values into reports. | Candidate scan records paths and classifications; no new sensitive literal is added. |
| Spoofing an old test setting as a new one | Rename internal environment variables with all producers and consumers; document any external test-runner migration explicitly. | New setting works, old setting is either rejected or intentionally retained with a documented boundary. |
| Denial of service from a renamed integration path | Update references in CI, scripts, documentation, and Go package declarations together. | Targeted Windows and Linux tests execute the renamed packages and subprocess paths. |
| Repudiation of inherited provenance | Keep legitimate Smallstep notices, copyrights, licensing, upstream URLs, historic module coordinates, and reference vectors intact. | Review identifies every retained legacy category and the reason it remains. |

The bounded audit searches tracked files and paths case-insensitively for
milestone labels, legacy names/services, machine-specific paths, and likely
secrets. Text hits in encoded fixtures are classified rather than edited.
History is examined separately and is never rewritten here. This inventory
does not establish that an unknown secret is absent. Real service behavior,
package content, and secret validity require separate qualification; no risk
is accepted by this document.
