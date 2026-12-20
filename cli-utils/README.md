# Bigfoot CA CLI utilities

This module provides utilities shared by the `bigfoot` command and
`bigfoot-ca` server. Its Go module path is
`github.com/BorealCryptosystems/bigfoot-ca/cli-utils`. It is developed as
part of the four-module repository and is not independently released here.

Build it with Go 1.27.5 from the module directory:

```sh
cd cli-utils
go build ./...
```

HTML and Markdown help exports write beneath the output directory selected by
the caller. Command and subcommand names must be single local path components;
the exporter rejects traversal names and symbolic links that leave that
directory. Existing generated files inside the directory may be replaced.

See the [project overview](../README.md), [contribution guide](../CONTRIBUTING.md)
and [security policy](../SECURITY.md). Its [Apache-2.0 license](LICENSE) and
retained source notices preserve upstream attribution.
