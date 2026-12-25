# Optional test inputs

The test suites use the following environment variables for optional real
components and external corpora. Set them only for an isolated test run.
`BIGFOOT_CLI_BIN` and `BIGFOOT_CA_BIN` must name built executables from the
same source candidate when running the real CA integration suites.

| Test suite | Variable | Value |
| --- | --- | --- |
| ML-DSA CA integration | `BIGFOOT_TEST_MLDSA_PROFILE` | `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` |
| SLH-DSA PostgreSQL integration | `BIGFOOT_TEST_SLH_POSTGRES_DSN` | DSN of an isolated test database |
| SQL proof adapter and HTTP integration | `BIGFOOT_DISPOSABLE_PROOF_SQL=1` | Disposable TLS databases only. Run `TestSQLProofAdapter` in `certificates/db` first with both `BIGFOOT_SQL_TEST_POSTGRES_DSN` and `BIGFOOT_SQL_TEST_MYSQL_DSN` and the test CA in `BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE`. For PostgreSQL, use a dedicated disposable `proofs` database with an owner for preparation and a separate `proof_runtime` login without schema or database creation privileges. Set `BIGFOOT_SQL_TEST_POSTGRES_RUNTIME_DSN` to that login on the same database. Preparation grants row access on the public tables to that role. For MySQL, supply `BIGFOOT_SQL_TEST_MYSQL_RUNTIME_DSN` for the separate `proof_runtime`@`%` login with only SELECT, INSERT, UPDATE and DELETE on `proofs`. The HTTP tests in `certificates/api` use these prepared stores. Set `BIGFOOT_TEST_SLH_POSTGRES_DSN` to the restricted PostgreSQL runtime DSN. A pre-provisioned PostgreSQL HTTP test also requires a runtime login without CREATE on the active schema or database. Fixture preparation creates tables and indexes and can widen MySQL columns. |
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
