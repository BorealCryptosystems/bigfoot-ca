package capabilities

import (
	"fmt"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func init() {
	command.Register(cli.Command{
		Name:        "capabilities",
		Usage:       "print local algorithms, build support and qualification as JSON",
		Description: "Includes composite signature and KEM profiles by operation and role. Activation is unknown until checked against an authorized deployment. No connection to a CA, token or key provider is made.",
		UsageText:   "**bigfoot capabilities**",
		Action: func(ctx *cli.Context) error {
			if ctx.NArg() != 0 {
				return fmt.Errorf("capabilities takes no arguments")
			}
			return capability.WriteJSON(ctx.App.Writer)
		},
	})
}
