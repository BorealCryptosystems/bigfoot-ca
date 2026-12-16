package acme

import (
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/acme/eab"
)

// Command returns the acme subcommand.
func Command() cli.Command {
	return cli.Command{
		Name:        "acme",
		Usage:       "manage ACME settings",
		UsageText:   "**bigfoot ca acme** <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot ca acme** command group provides facilities for managing ACME.`,
		Subcommands: cli.Commands{
			eab.Command(),
		},
	}
}
