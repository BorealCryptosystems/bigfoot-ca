// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
)

func init() {
	command.Register(cli.Command{
		Name:      "ra-init",
		Usage:     "initialize the RA journal of a stopped classical authority",
		UsageText: "**bigfoot-ca ra-init** <ca.json>",
		Action: func(ctx *cli.Context) error {
			if ctx.NArg() != 1 {
				return errors.New("ra-init requires exactly one configuration file")
			}
			cfg, e := config.LoadConfiguration(ctx.Args().First())
			if e != nil || cfg.Validate() != nil {
				return errors.New("invalid RA configuration")
			}
			return ca.InitializeRAOperations(cfg)
		},
	})
}
