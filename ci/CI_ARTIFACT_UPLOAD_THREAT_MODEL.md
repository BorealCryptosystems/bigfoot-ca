# CI qualification artifact upload threat model — version 3

Scope: the GitHub Actions build matrix stores `report.json`, command logs and version/module graphs in `.txt` files, temporary `.mod`/`.sum` graphs under `modfiles`, and unsigned executable test builds under the fixed runner temporary directory. The upload selects only `report.json`, `*.txt` and `modfiles/**` even when the matrix command fails. Executables remain on the runner and are not published as artifacts. The report contains binary names, sizes and SHA-256 checksums. This change does not publish release packages or grant repository write access.

Method: OWASP and STRIDE at the boundary between untrusted pull request source, the runner, and GitHub artifact storage. The source and generated logs are untrusted. The workflow has `contents: read`, uses no signing key or release token, and disables persisted checkout credentials. The artifact name derives only from the fixed OS/profile matrix, and the upload path is fixed outside the checkout. Retention is seven days. The official `actions/upload-artifact` action is pinned to the immutable v4.6.2 commit `ea165f8d65b6e75b540449e92b4886f43607fa02` (MIT); its tag-to-commit and license were checked against the GitHub repository on 21 December 2026.

| Threat | Control | Evidence and limit |
| --- | --- | --- |
| Tampering with the action supply chain | Full reviewed commit SHA; no floating tag | GitHub release/tag API and workflow diff; hosted execution still required |
| Exfiltration through a malicious PR or generated log | No secrets, no write token, explicit evidence file patterns under fixed temporary output path, read-only job permissions | Static workflow inspection; source-controlled tests must not write secrets to logs |
| Failure hides diagnostics | `if: always()` after the matrix, with the existing matrix failure report | Local matrix tests and workflow syntax inspection; a failure before output creation has no files to upload and is warned |
| Unsigned CI binary mistaken for a release | Select evidence files only; keep unsigned executables out of the upload | File inventory of `ci/matrix.go` and workflow patterns; hosted artifact content still requires observation |
| Artifact overwrite or resource exhaustion | Unique fixed matrix names, seven-day retention, evidence-only patterns | Workflow inspection; actual hosted artifact sizes remain to be measured |

This model does not attest the generated binaries or replace signed release checksums. The hosted upload and retained artifact must be observed on the exact candidate before that CI evidence can be marked PASS.

## Retained and required test suites

All `go test -json` logs, including the issuance partitions, pass through
`suiteOutcomes`. Uploaded logs contain terminal test/package results, bounded
source locations and elapsed times, not arbitrary test output. Go stderr is not
mixed into the JSON event stream or uploaded. A compiler failure before events
can therefore have only an exit status, with no compiler message; local diagnosis
is required in that case. This deliberate disclosure limit must not be presented
as a successful or fully diagnosed build.

Full campaigns check mandatory package, root and leaf results in the same
invocation that discovers the tests. They require all 24 SLH-DSA and HashSLH-DSA
variants in each of 12 paths and the two real CA/CLI scenarios. Quick campaigns
keep the separate regression selection. Different instrumentation, dependency
graphs, external fixtures and issuer selections keep separate runs. Only static
command labels, exit status and duration are added to progress output.
The report records elapsed milliseconds for each executed command.
Mandatory regressions require their named roots and administrative leaves. Missing tests, skipped children, duplicate results, failures and incomplete
streams fail that gate. Optional SQL, hardware and external-peer prerequisites
remain visible as skips in the retained suite. A skipped case is not qualified.
`ci/matrix_test.go` and `ci/regressions_test.go` exercise the evidence parser and
selection failures. Local replay does not attest hosted artifact contents, the
Windows job, or the hosted full-suite resource budget.
