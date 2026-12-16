package capabilities

import (
	"fmt"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func init() {
	command.Register(cli.Command{
		Name:      "capabilities",
		Usage:     "print the capabilities of this build as JSON",
		UsageText: "**bigfoot capabilities**",
		Action: func(ctx *cli.Context) error {
			if ctx.NArg() != 0 {
				return fmt.Errorf("capabilities takes no arguments")
			}
			return capability.WriteJSON(ctx.App.Writer)
		},
	})
}
