# Scripts folder

`install-bigfoot-ra.sh` configures a Registration Authority from locally
installed `/usr/bin/bigfoot` and `/usr/bin/bigfoot-ca`. It does not download
upstream executables. The script uses `/etc/bigfoot-ca`, the `bigfoot`
service account and `bigfoot-ca.service`; review its generated configuration
and provisioner settings before running it.

## badger-migration

badger-migration is a tool that allows migrating data from BadgerDB (v1 or
v2) to MySQL or PostgreSQL.
