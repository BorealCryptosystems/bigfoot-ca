package path

import (
	"fmt"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
)

func init() {
	cmd := cli.Command{
		Name:      "path",
		Usage:     "print the configured bigfoot path and exit",
		UsageText: "**bigfoot path** [**--base**] [**--profile**]",
		Description: `**bigfoot path** command prints the configured bigfoot path and exits.

When using contexts to manage 'bigfoot-ca' environments, this command will return
the current authority path. If no current context is configured this command the
default bigfoot path of $HOME/.bigfoot, which can be overridden with the **BIGFOOTPATH**
environment variable.

## EXAMPLES

Get the path with no current context configured:
'''
$ bigfoot path
/Users/example/.bigfoot
'''

Get the path with no current context and environment variable BIGFOOTPATH overriding the default:
'''
$ export BIGFOOTPATH=/tmp/bigfoot
$ bigfoot path
/tmp/bigfoot
'''

Get the path with a current context (configured at $BIGFOOTPATH/current-context.json):
'''
$ cat $(bigfoot path --base)/current-context.json
{"context": "machine.example.invalid"}

$ bigfoot path
/Users/example/.bigfoot/authorities/machine.example.invalid
'''

Get the base path:
'''
$ bigfoot path --base
/Users/example/.bigfoot
'''

Get the base path with environment variable BIGFOOTPATH overriding the default:
'''
$ export BIGFOOTPATH=/tmp/bigfoot
$ bigfoot path --base
/tmp/bigfoot
'''

Get the path of the current profile:
'''
$ cat $(bigfoot path --base)/current-context.json
{"context": "ca.acme.net"}

$ cat $(bigfoot path --base)/contexts.json
{
	"ca.beta.net": {
        "profile": "beta-corp",
        "authority": "machine.beta.net"
    },
	"ca.acme.net": {
        "profile": "example-corp",
        "authority": "machine.acme.net"
    }

}
$ bigfoot path --profile
/Users/example/.bigfoot/profiles/beta-corp
'''
`,
		Flags: []cli.Flag{
			cli.BoolFlag{
				Name:  "base",
				Usage: "Return the base of the bigfoot path",
			},
			cli.BoolFlag{
				Name:  "profile",
				Usage: "Return the base path of the currently configured default profile",
			},
		},
		Action: cli.ActionFunc(func(ctx *cli.Context) error {
			if ctx.Bool("base") {
				fmt.Println(step.BasePath())
				return nil
			}
			if ctx.Bool("profile") {
				fmt.Println(step.ProfilePath())
				return nil
			}
			fmt.Println(step.Path())
			return nil
		}),
	}

	command.Register(cmd)
}
