// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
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
			cfg, e := maintenancecli.LoadOwnerOnlyCAConfig(ctx.Args().First())
			if e != nil || cfg.Validate() != nil {
				return errors.New("invalid RA configuration")
			}
			return ca.InitializeRAOperations(cfg)
		},
	})
	command.Register(cli.Command{
		Name:      "ra-close",
		Usage:     "permanently reject a reserved RA operation on a stopped authority",
		UsageText: "**bigfoot-ca ra-close** <absolute-ca.json> <operation-id> <owner> <request-sha256>",
		Action: func(ctx *cli.Context) error {
			if ctx.NArg() != 4 {
				return errors.New("expected configuration, operation ID, owner and request digest")
			}
			cfg, e := maintenancecli.LoadOwnerOnlyCAConfig(ctx.Args().First())
			if e != nil || cfg.Validate() != nil {
				return errors.New("invalid RA configuration")
			}
			return ca.CloseRAReservation(cfg, ctx.Args().Get(1), ctx.Args().Get(2), ctx.Args().Get(3))
		},
	})
}
