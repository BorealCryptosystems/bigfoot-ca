# Bigfoot CA server module

This module contains the `bigfoot-ca` server, its certificate authority,
provisioners, ACME and SSH services, storage drivers and MTC services. Build
the server with Go 1.27.4 from the module directory:

```sh
cd certificates
go build -o bigfoot-ca ./cmd/bigfoot-ca
```

The [root README](../README.md) describes the project and its current
qualification status. Consult the [capability matrix](../CAPABILITIES.md)
for profiles and restrictions, [SQL storage behavior](SQL.md) for PostgreSQL
and MySQL configuration, and [SECURITY.md](../SECURITY.md) for private reports.
The MTC implementation and its distinct trust model are described in
[mtc/README.md](mtc/README.md).

Its [Apache-2.0 license](LICENSE), retained source notices and historical
[changelog](CHANGELOG.md) preserve upstream attribution. The
[root README](../README.md) describes the origin of this fork.
