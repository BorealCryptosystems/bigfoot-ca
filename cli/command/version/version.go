package version

import (
	"fmt"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

func init() {
	cmd := cli.Command{
		Name:        "version",
		Usage:       "display the current version of the cli",
		UsageText:   "**bigfoot version**",
		Description: `**bigfoot version** prints the version of the cli.`,
		Action:      Command,
		Flags: []cli.Flag{
			flags.HiddenNoContext,
		},
	}

	command.Register(cmd)
}

// Command prints out the current version of the tool
func Command(*cli.Context) error {
	fmt.Printf("%s\n", step.Version())
	fmt.Printf("Release Date: %s\n", step.ReleaseDate())
	return nil
}
