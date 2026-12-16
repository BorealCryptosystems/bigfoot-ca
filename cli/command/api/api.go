package api

import (
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/api/token"
)

func init() {
	cmd := cli.Command{
		Hidden:    true,
		Name:      "api",
		Usage:     "authenticate to an external management API",
		UsageText: "**bigfoot api** <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot api** provides commands for connecting to an external management API.
`,
		Subcommands: cli.Commands{
			token.Command(),
		},
	}

	command.Register(cmd)
}
