# Local development

Use Go 1.27.5 and the repository's `go.work` to build the four modules
together. From the repository root:

```sh
go version
(cd crypto && go build ./...)
(cd cli-utils && go build ./...)
(cd certificates && go build ./...)
(cd cli && go build ./...)
```

Run affected package tests from the relevant module directory and report
the commands and results. Database, KMS, TLS and SSH integration tests may
need real external components or platform facilities. Consult the
[contribution guide](../../CONTRIBUTING.md) for review and security reporting.

The `bigfoot` executable is built from `cli/cmd/bigfoot`; the server is built
from `certificates/cmd/bigfoot-ca`. The [naming guide](../../BINARY_NAMES.md)
lists their executable names and configuration directories.
