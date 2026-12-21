# Go 1.27 compatibility cleanup threat model — version 2

Method: STRIDE and OWASP review of Go source selection at the build boundary, extending the initial compatibility inventory. The supported toolchain starts at Go 1.27.5. Inputs are tracked `.go` paths, `//go:build` expressions, recognized GOOS/GOARCH filename suffixes, the four module graphs and the local third-party fork. An attacker or mistaken contributor could delete an active test or provider implementation while treating a filename as proof of exclusion. Assets are regression coverage, public API behavior, cryptographic availability and build identity.

| Threat | Control | Evidence |
| --- | --- | --- |
| Tampering or elevation by deleting active code | Delete only files whose build expression is false on every supported Go 1.27.5 platform/tag. Preserve positive `go1.18`, `go1.19`, `go1.23`, `go1.24`, `go1.26` and `go1.27` expressions. | Inventory of version constraints and suffixes; `go list` active/ignored files before and after. |
| Repudiation through lost negative tests | Compare each excluded test with its active counterpart before removal. | SCEP Windows-client case uses the `go1.23` parser fixture; URI parse case uses the `go1.19` version. Targeted tests on Windows and Linux. |
| Denial of service through absent FIPS API | Keep `fipsutil.go` and `fipsutil_go126.go`, which jointly provide `Enabled`, `Only`, `Version`, `BuildVersion`, and `Validated` on Go 1.27.5. | `go list` and targeted package tests on both platforms. |
| False claim that FIPS fork code is dead | Preserve third-party expressions `!go1.27 || fips140v1.0`; they are active under the FIPS build tag. Preserve positive Go version constraints in the fork. | Static expression audit, no change to third-party code or licenses. |

The only candidate removals are `certificates/test/integration/scep/windows_test.go` (`!go1.23`), `crypto/kms/uri/uri_other_test.go` (`!go1.19`) and `crypto/fipsutil/fipsutil_other.go` (`!go1.24`). Filename suffixes alone are not interpreted as Go version constraints. Removal changes the ability to build on unsupported older Go versions and has no executable effect under Go 1.27.5. Targeted tests and build selection are bounded evidence, not a substitute for the complete source campaign on an integrated candidate. No residual risk is accepted by this model.
