# JWX interoperability module dependency threat model

Version 1, 21 December 2026. Scope: the standalone Go module in this
directory, which tests JOSE interoperability with independent JWX providers
and consumes the local Bigfoot crypto module. Its indirect `x/crypto` and
`x/text` requirements must agree with the minimum versions selected by that
local crypto module. The change is limited to module requirements and sum
entries; no protocol, API, product code or provider implementation changes.

Method: STRIDE across the module file, local replacement, Go module proxy,
checksum database, downloaded source and test process; OWASP review of
dependency integrity, downgrade and CI configuration. Sources: this module's
`go.mod`/`go.sum`, `crypto/go.mod`/`go.sum`, the local `third_party/xcrypto`
license and source, Go 1.27.5 module selection (`go mod tidy -diff` and
`go list -mod=readonly`), and the release qualification contract.

Assets are the selected cryptographic code, reproducible interoperability
tests, module graph, checksum lock and correct attribution. Actors are the
maintainer, Go toolchain, module proxy, checksum database and independent JWX
libraries. An attacker may supply a modified module archive or metadata,
alter an untrusted CI environment, or exploit a stale version requirement.
The local checkout and approved cache are assumed controlled by the
maintainer; compromise of those inputs is a residual supply-chain risk.

| Threat | Likelihood / impact | Required control | Negative and positive proof |
| --- | --- | --- | --- |
| Stale indirect version causes different selected crypto behavior or stops tests (tampering, availability) | Medium / medium | Align only `x/crypto` and `x/text` with the existing local crypto minimums | `go mod tidy -diff` empty; `GOWORK=off go list -deps -test ./...` under `-mod=readonly` succeeds |
| Downloaded archive differs from the approved module (spoofing, tampering) | Low / high | Preserve exact versions and published `h1:` sums; verify module cache and use a locked offline mirror for final tests | Sum mismatch must fail; `go mod verify` and offline build/test results |
| Workspace hides a standalone module defect (repudiation, availability) | Medium / medium | Test this module with `GOWORK=off`; separately test a temporary workspace when local `xcrypto` fork integration matters | Standalone and temporary-workspace results reported separately; no silent workspace edit |
| Unreviewed dependency or license enters release (information disclosure, supply chain) | Low / high | Restrict changes to versions already required and checksummed by `crypto`; retain Go Authors BSD license and provenance | Diff contains only two version selections and corresponding sums; no code or license file change |

The standalone module may resolve `golang.org/x/crypto` from the upstream
module because replacements in dependency modules are not inherited. The
project workspace selects the local fork for its four application modules.
Any assertion about the fork in this standalone module requires a separate
temporary-workspace test; a standalone PASS alone cannot establish it.
