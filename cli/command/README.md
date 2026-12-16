# Adding a Bigfoot command

Commands use `github.com/urfave/cli`. Keep each command group in a package
with its own flags, action, validation and tests. Register top-level commands
through the command registry and import their packages from
`cli/cmd/bigfoot/main.go` as needed. Shared flags and errors belong in the
existing `cli/flags` and `cli-utils` packages.

Use the fork's module paths under
`github.com/BorealCryptosystems/bigfoot-ca/`. Document visible behavior and
add success and refusal tests. See the [contribution guide](../../CONTRIBUTING.md)
and [local development guide](../docs/local-development.md).
