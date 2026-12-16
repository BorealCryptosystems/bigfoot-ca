package token

import (
	"github.com/urfave/cli"
)

// Command returns the token subcommand.
func Command() cli.Command {
	return cli.Command{
		Name:      "token",
		Usage:     "create tokens for connecting to an external management API",
		UsageText: "bigfoot api token <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Subcommands: cli.Commands{
			createCommand(),
		},
		Description: `**bigfoot api token** command group provides commands for creating the
tokens required to connect to an external management API.
`,
	}
}

// common flags
var (
	apiURLFlag = cli.StringFlag{
		Name:  "api-url",
		Usage: "URL of the upstream management API; the default is not qualified for Bigfoot CA",
		Value: "https://gateway.smallstep.com",
	}
	audienceFlag = cli.StringFlag{
		Name:  "audience",
		Usage: "Request a token for an audience other than the API Gateway",
	}
)
