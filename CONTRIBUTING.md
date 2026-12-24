# Contributing to Bigfoot CA

Bigfoot CA welcomes focused bug fixes, documentation improvements, tests and
feature proposals. Please read the [project overview](README.md),
[capability matrix](CAPABILITIES.md), and the relevant module documentation
before changing a public interface or cryptographic protocol.

## Report an issue

Use the [Bigfoot CA issue tracker](https://github.com/BorealCryptosystems/bigfoot-ca/issues)
for non-sensitive defects. Include the command or API, the observed and
expected behavior, the operating system, the Go version when relevant, and a
small reproducer with synthetic data. Send security findings privately as
described in [SECURITY.md](SECURITY.md).

## Build and check a change

Use Go 1.27.5, the toolchain named in `go.work`. The four modules and local
forks are developed together from one checkout. Build each module from its own directory:

```sh
go version
(cd crypto && go build ./...)
(cd cli-utils && go build ./...)
(cd certificates && go build ./...)
(cd cli && go build ./...)
```

Run the tests relevant to a change from each affected module, for example:

```sh
cd crypto
go test ./...
```

Repeat from `cli-utils`, `certificates` or `cli` as applicable. Some integration
tests require real databases, external tools, Linux permissions or other
services; state exactly which checks ran and which did not. Do not substitute
mock services for a required interoperability check. Format changed Go files
with `gofmt` and check the diff before submitting.

Run both CGO configurations for affected packages. `CGO_ENABLED=0` checks the
portable build; `CGO_ENABLED=1` enables the PKCS #11 integration on supported
systems. A successful compile does not establish that a token or mechanism
works. Use a disposable SoftHSM token for the PKCS #11 suite and provide
`BIGFOOT_PKCS11_TEST_MODULE`, `BIGFOOT_PKCS11_TEST_TOKEN`, and
`BIGFOOT_PKCS11_TEST_PIN` through a protected test environment. Never commit
the PIN, token contents, or generated private keys. SoftHSM's available
Cryptoki mechanisms determine which algorithms can be exercised.

SQL integration tests require isolated, disposable PostgreSQL and MySQL
databases. The main test variables are `BIGFOOT_SQL_TEST_POSTGRES_DSN` and
`BIGFOOT_SQL_TEST_MYSQL_DSN`; see [SQL testing](certificates/SQL.md#testing-classic-acme-finalization)
and the affected test for any additional administration credential. A skipped
test does not qualify a database engine. Keep connection strings out of logs
and shell history. Integration tests using external services or clocks must
record the actual provider, version, configuration, and result.

For affected packages, run the normal tests and relevant negative tests on
Windows and Linux. Use `go test -race` where shared state or concurrency is
changed; the race detector is a bounded check, not a proof of race freedom.
Go fuzz targets can be listed with `go test ./... -list '^Fuzz'` from a module.
Run selected fuzz targets with a fixed corpus and `-fuzztime` budget, then
record the target, corpus, duration, crashes, and limits. Preserve useful
regression inputs with their provenance. Do not label a bounded campaign
exhaustive.

Included upstream Go source has per-file provenance manifests under
`third_party/xcrypto`, `third_party/nosql`, and `crypto/internal/slhcore`.
When changing those files, review the upstream revision, applicable license,
local adaptation and consumers; then update the corresponding manifest and
run `python3 ci/check-included-provenance.py` and
`python3 -m unittest ci/test_included_provenance.py`. TLS fork provenance is
tracked separately in `crypto/mtctls/PROVENANCE.tsv` and its Go tests. Retain
existing upstream notices exactly and document deviations before claiming
compatibility or qualification.

## Check the operation inventory

Run from an isolated, clean checkout of the exact revision under test.
Keep the evidence directory outside that checkout. Pin the Git tree
before starting Go. For example, in Bash with Python 3 and Go installed

```bash
set -euo pipefail
export BIGFOOT_QUALIFICATION_TREE="$(git rev-parse 'HEAD^{tree}')"
: "${EVIDENCE_DIR:?select a private existing directory}"
GO111MODULE=off GOWORK=off go test -count=1 -json -run '^TestHTTPBindings$' ./ci/e2e |
  python3 -B ci/qualification.py collect >"$EVIDENCE_DIR/inventory.json"
python3 -B ci/qualification.py plan "$EVIDENCE_DIR/inventory.json" >"$EVIDENCE_DIR/targets.json"
GO111MODULE=off GOWORK=off go test -count=1 -v -run '^TestFunctionalInventory' ./ci/e2e
```

Run each package and scenario in the plan with its real prerequisites.
Capture each distinct `go test -count=1 -json` stream with `collect` in a
separate file. Include the PostgreSQL and MySQL integration runs for the
SQL scenarios. The databases are optional for ordinary local operation.
Pass the inventory first to `python3 -B ci/qualification.py verify` followed
by the collected files. Keep the plan, inventory and terminal results.
A failed, skipped, interrupted or missing required case prevents a pass.
The checked-in [child plan](ci/qualification_children.json) names required
subtests even when a parent returns early. Review any change to this plan
against the intended behavior before the run.

The collector checks the pinned tree when reading the stream and again
before returning. It cannot establish how a previously captured stream
was produced or detect a temporary substitution during execution. Keep
the runner, checkout, binaries and evidence under exclusive control.
The inverse inventory compares names and receivers within each package
against [reviewed groups](ci/e2e/testdata/function-groups.txt). Review and
classify changed declarations before updating a group digest. Changes
inside an existing function still require code review and behavioral tests.

## Submit a change

Keep changes scoped to one complete behavior. Update the relevant tests and
user documentation when behavior, configuration, storage or a public API
changes. Explain compatibility and migration effects. Preserve existing
copyright notices and licenses, and identify the origin and license of any
new third-party code. Pull requests must not contain private keys, credentials,
internal working records or tool-specific instruction files.

Bigfoot-authored content at the repository root uses the
[Apache-2.0 license](LICENSE). The module licenses are in `certificates/LICENSE`, `cli/LICENSE`,
`cli-utils/LICENSE` and `crypto/LICENSE`; incorporated third-party code may
have its own license and attribution. See [CONTRIBUTORS.md](CONTRIBUTORS.md).
No contributor agreement is stated by this guide.
