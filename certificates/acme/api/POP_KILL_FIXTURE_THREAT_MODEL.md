<!-- Copyright 2026 BorealCryptosystems. SPDX-License-Identifier: Apache-2.0. -->

# PoP process-kill fixture threat model

Revision 1. This model covers the test fixture for interrupted ACME PoP
issuance and offline repair. It does not change the backup guard, issuance
flow, or recovery decision. Method: OWASP trust-boundary analysis and STRIDE.
The applicable product controls are the owner-only directory and descriptor
checks in `internal/maintenancecli` and `internal/poprepair`; the release
qualification record for P1-11 retains the operational ancestor-replacement
limit.

The protected assets are the ACME and authority databases, private backup,
order state, issuance trace, and the truth of the interruption test. Actors are
the test runner, two killed child processes, the offline repair session, and
an untrusted local actor who could replace or read a writable path. The
boundary is crossed when the parent test gives a directory path to a child
and later asks the repair code to create a backup below that directory.

Go 1.27.5 `testing.T.TempDir` creates the returned numbered subdirectory with
`os.Mkdir(..., 0o777)`. On Linux with umask 022, that leaf is 0755. A test
directory's temporary nature therefore does not establish owner-only access.
This behavior was inspected in the exact toolchain used for qualification.

| Threat | Invariant and control | Negative evidence |
| --- | --- | --- |
| Local reader sees backup files (I) | Parent of a new backup is owner-only before any copy. The fixture explicitly makes its test root private. | Public-parent refusal tests in `internal/poprepair` remain unchanged and pass. |
| Path replacement redirects backup (T/E) | Production checks parent identity and opened handles; the fixture supplies a stable path without bypassing those checks. | Existing replacement and symlink refusal tests continue to execute. |
| Fixture failure conceals kill/recovery defect (R) | Child reaches each selected phase; parent kills it, reopens real stores, diagnoses and repairs. | All eight phases for bbolt and both Badger versions complete with expected outcomes; interrupted repair resumes in a new session. |
| Privilege change weakens production policy (E) | Apply the existing cross-platform test-only private-directory helper; do not alter `PrivateOutputParent` or relax file modes. | Diff contains only fixture calls; guard tests still reject public or changed parents. |
| A test pretends to be an external SQL/HSM component (S) | These tests use their real local NoSQL backends and process boundaries, with no substitute for the protected target. | Child exits and persistent state are observed after process termination. |

The fixture makes no claim that a local attacker can never rename an ancestor.
Its privately owned test root is an explicit precondition for exercising the
offline repair behavior, not an acceptance of the residual operational risk.
