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
