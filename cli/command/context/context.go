package context

import (
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
)

// init creates and registers the ca command
func init() {
	cmd := cli.Command{
		Name:      "context",
		Usage:     "manage certificate authority contexts",
		UsageText: "**bigfoot context** [global-flags] <subcommand> [arguments] [subcommand-flags]",
		Description: `**bigfoot context** command group provides facilities to manage certificate
authority contexts.

## EXAMPLES

'''
$ cat $(bigfoot path --base)/contexts.json
{
    "alpha-one": {
        "authority": "alpha-one.ca.example.com",
        "profile": "alpha-one"
    },
    "alpha-two": {
        "authority": "alpha-two.ca.example.com",
        "profile": "alpha-two"
    },
    "beta": {
        "authority": "beta.ca.example.com",
        "profile": "beta"
    }
}
'''

Select the default certificate authority context:
'''
$ bigfoot context select alpha-one
'''

List the available certificate authority contexts:
'''
$ bigfoot context list
▶ alpha-one
alpha-two
beta
'''`,
		Subcommands: cli.Commands{
			currentCommand(),
			listCommand(),
			removeCommand(),
			selectCommand(),
		},
	}

	command.Register(cmd)
}
