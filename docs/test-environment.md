# Optional test inputs

The test suites use the following environment variables for optional real
components and external corpora. Set them only for an isolated test run.
`BIGFOOT_CLI_BIN` and `BIGFOOT_CA_BIN` must name built executables from the
same source candidate when running the real CA integration suites.

| Test suite | Variable | Value |
| --- | --- | --- |
| ML-DSA CA integration | `BIGFOOT_TEST_MLDSA_PROFILE` | `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` |
| SLH-DSA PostgreSQL integration | `BIGFOOT_TEST_SLH_POSTGRES_DSN` | DSN of an isolated test database |
| ML-KEM ACVP | `BIGFOOT_TEST_MLKEM_ACVP_DIR` | Directory containing the ACVP corpus |
| Composite interop | `BIGFOOT_TEST_COMPOSITE_INTEROP_DIR` | Interop export directory |
| Composite interop | `BIGFOOT_TEST_COMPOSITE_BC_FIXTURE_DIR` | Bouncy Castle fixture directory |
| Composite extended interop | `BIGFOOT_TEST_COMPOSITE_EXTENDED_INTEROP_DIR` | Extended interop directory |
| Composite benchmark | `BIGFOOT_TEST_COMPOSITE_EXTENDED_BENCH_DIR` | Benchmark output directory |
| Composite Unicode oracle | `BIGFOOT_TEST_COMPOSITE_UNICODE_ORACLE` | Oracle data path |

The earlier test variable names `BIGFOOT_P03_PROFILE`,
`BIGFOOT_S02_POSTGRES_DSN`, `BIGFOOT_K02_ACVP_DIR`, and the `C04_*` names are
no longer read. Update local test scripts to the names above. These variables
are test controls; this change does not alter CA configuration or protocol
identifiers. Internal child-process variables have likewise been renamed and
should not be set by users.

## Population administration and lifecycle tests

Start at the root of a fresh checkout with the repository Go workspace.
Use a private temporary directory. Tests create synthetic identities,
independent CA keys and real registries. Use the host's executable suffix
when building for Windows. For example, on Linux with a POSIX shell:

```sh
out=$(mktemp -d)
go build -o "$out/bigfoot" ./cli/cmd/bigfoot
export BIGFOOT_CLI_BIN="$out/bigfoot"
go test -count=1 -timeout=300s -run '^TestPopulationAdministration(CLI)?$' ./certificates/ca
```

Use the [scenario commands](population-scenarios.md) for scheduled changes,
incident analysis and post-rekey return. On a race-detector platform with
CGO, use `-race` and the test-only `bigfoot_ra_faults` tag for the
interrupted-delivery case. The isolated issuer fixture suite also exercises
this case, along with the PostgreSQL and MySQL tests. Use disposable
databases and test credentials. Avoid parallel jobs on the same tables.
Use `ci/driver_profiles.py` for build profiles and the in-memory issuance
check. The WebAssembly link check does not execute a browser.

Restrict access to inventories and test output. Retain the source revision,
build flags, driver, test names, timings and sanitized outcomes. Never retain
private keys, bearer tokens, credential files or database URLs in CI logs.
