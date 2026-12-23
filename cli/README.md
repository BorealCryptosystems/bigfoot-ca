# Bigfoot CA command-line module

This module builds the Bigfoot CA 0.4.0 `bigfoot` command. Check the
[software build requirements](../docs/composite-profiles.md#software-build)
for Brainpool support. With Go 1.27.5, run from the repository root:

```sh
cd cli
go build -o bigfoot ./cmd/bigfoot
```

See the [root README](../README.md) and [capability matrix](../CAPABILITIES.md)
for project status, profiles and restrictions. The [executable naming guide](../BINARY_NAMES.md)
describes migration from upstream commands. Detailed guides cover
[composite X.509](docs/composite.md), [SLH-DSA](docs/slh-dsa.md),
[ML-KEM](docs/ml-kem.md) and [MTC](docs/mtc.md).

`bigfoot oauth` does not bundle OAuth client credentials. Supply
`--client-id` and, when the provider requires it, `--client-secret`, or use
`--account` with a supported client configuration file. A client secret passed
as a command-line argument may be visible in shell history or process listings.
Without a client ID from either source, the command refuses before contacting
the provider.

Contributions follow the [repository guide](../CONTRIBUTING.md); security
reports use [the private channel](../SECURITY.md). The retained
[Apache-2.0 license](LICENSE), source notices and historical
[changelog](CHANGELOG.md) preserve upstream attribution. The
[root README](../README.md) describes the origin of this fork.
