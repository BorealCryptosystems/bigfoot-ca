package context

import (
	"encoding/json"
	"fmt"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

func currentCommand() cli.Command {
	return cli.Command{
		Name:      "current",
		Usage:     "current returns the name of the current context",
		UsageText: "**bigfoot context current** [**--json**]",
		Description: `**bigfoot context current** returns the name of the current context.

## EXAMPLES

List all certificate authority contexts:
'''
$ bigfoot context current
test-ca
'''

'''
$ bigfoot context current --json
{"name":"test-ca","authority":"internal.ca.example.com","profile":"test-ca"}
'''`,
		Action: command.ActionFunc(currentAction),
		Flags: []cli.Flag{
			flags.HiddenNoContext,
			cli.BoolFlag{
				Name:  "json",
				Usage: `Return stringified JSON containing the main attributes of a context.`,
			},
		},
	}
}

func currentAction(ctx *cli.Context) error {
	cur := step.Contexts().GetCurrent()
	if cur == nil {
		return errors.New("no context selected")
	}

	if ctx.Bool("json") {
		b, err := json.Marshal(struct {
			Name      string `json:"name"`
			Authority string `json:"authority"`
			Profile   string `json:"profile"`
		}{
			Name:      cur.Name,
			Authority: cur.Authority,
			Profile:   cur.Profile,
		})
		if err != nil {
			return err
		}
		fmt.Printf("%s\n", b)
	} else {
		fmt.Printf("%s\n", cur.Name)
	}
	return nil
}
