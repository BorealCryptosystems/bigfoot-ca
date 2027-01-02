# Test selection and evidence

The build matrix runs mandatory ACME preview, finalization, MTC lifecycle and
configuration regressions on every supported compiler profile. It builds the
actual CLI and CA before those tests. Missing named tests, skipped children,
duplicate terminal results and failed or incomplete streams fail this gate.
The administrative preview matrix checks HTTP, SDK and CLI independently.

Use `--full=true` with `ci/matrix.go` and `ci/regressions.go` to run all retained
software test packages. Package discovery uses `./...` in the four product
modules, the retained linkedca/nosql/xcrypto source modules and the independent
JWX peer, rather than a historic package allow-list.
CLI-utils runs in both selections. The expensive Linux OpenSSL issuer/subject
matrices keep their checked partitions and are excluded only from the general
pass that would duplicate them. The standalone wolfSSL C peers remain separate
native interoperability programs, not C source files linked into Go tests.

The Linux OpenSSL job automatically enables the full selection on pushes and
pull requests. The workflow input can additionally enable it on portable jobs.
The workflow also runs the Python source-check and evidence-reader unit tests.
Those parser tests do not substitute for protocol or cryptographic
interoperability tests.

Tests needing SQL databases, hardware, external peers or platform facilities
retain their real prerequisite checks. A source file retained for such a test
does not assert that the facility is present on a generic CI runner. Full-suite
reports retain skipped cases explicitly. A build pass is not qualification of
a skipped hardware, SQL or protocol case; the associated deployment campaign
must supply its real prerequisites and require their terminal successful results.
The real ML-DSA startup/TLS suite runs separately for all three ML-DSA profiles.
On Linux it requires `BIGFOOT_OPENSSL_BIN` pointing to an ML-DSA-capable peer;
the workflow selects the installed OpenSSL only when it announces that support.
An absent peer is recorded as skipped, while an explicitly selected peer that
fails its exchange fails the campaign. No upstream test or rejection is disabled.

Remove obsolete tests only after checking the behavior and dependencies. An
upstream name or copyright does not make a test obsolete. Tests of active
inherited functionality belong in the current suite, with their notices intact.
The former website scrape for a vendor root certificate was intentionally
disabled on CI and tested a mutable download page rather than an issuance path;
it has been removed. Local attestation checks, certificate validity checks and
their fixtures remain covered by the retained cloud KMS test package.
The permanently skipped SKAE example has been replaced with an executed check
of the existing API's explicit refusal. This does not implement SKAE support.

## Certificate populations

The mandatory selection includes the registry and decision suites, real
population administration, CLI, ACME, migration, recovery-independent
lifecycle, exposure and CRL cases. The retained full software run also
checks 4,097 issued leaves, page integrity, large group changes and policy
documents, and logical revisions of 2,097,151, 2,097,152, 2,097,153 and
4,194,305 bytes. The physical limit applies to each encoded store value.
The full run requires terminal results for the named volume tests and
their selected children. Fuzz seed execution is a finite regression check.

Use [the three scenarios](population-scenarios.md) to inspect individual
decisions and signed leaves. The [environment guide](test-environment.md)
covers interrupted delivery, the real CLI and optional storage services.
An issued result after a lost response must be read back without another
signing invocation. Compare the receipt and certificate fingerprints,
not only the HTTP status. See the [threat model](population-threat-model.md)
for the failure cases that these tests cover.
