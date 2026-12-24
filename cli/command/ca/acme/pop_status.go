// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
)

func popDiagnosticCommand() cli.Command {
	return cli.Command{
		Name:  "pop",
		Usage: "Inspect proof-of-possession state with all writers stopped",
		Subcommands: cli.Commands{{
			Name:  "status",
			Usage: "Read quotas, reservations, retained incidents and optionally one protected order",
			Flags: []cli.Flag{
				cli.StringFlag{Name: "ca-config", EnvVar: step.IgnoreEnvVar, Usage: "Absolute owner-only CA configuration file"},
				cli.StringFlag{Name: "order-file", EnvVar: step.IgnoreEnvVar, Usage: "Absolute owner-only order reference file"},
				cli.StringFlag{Name: "maintenance-config", EnvVar: step.IgnoreEnvVar, Usage: "SQL maintenance CA configuration file"},
				cli.StringFlag{Name: "maintenance-principal", EnvVar: step.IgnoreEnvVar, Usage: "Separate SQL maintenance login"},
				cli.StringSliceFlag{Name: "writer-principal", EnvVar: step.IgnoreEnvVar, Usage: "Excluded SQL writer login, repeat for all writers"},
				cli.BoolFlag{Name: "json", Usage: "Print the diagnostic as JSON"},
			},
			Action: cli.ActionFunc(popStatus),
		}},
	}
}

func popStatus(cmd *cli.Context) error {
	if cmd.NArg() != 0 || cmd.String("ca-config") == "" ||
		cmd.IsSet("order-file") && cmd.String("order-file") == "" {
		return ca.ErrPoPInspectionRefused
	}
	status, err := ca.ReadOfflinePoPStatus(context.Background(), ca.OfflinePoPOptions{
		CAConfig:             cmd.String("ca-config"),
		OrderFile:            cmd.String("order-file"),
		MaintenanceConfig:    cmd.String("maintenance-config"),
		MaintenancePrincipal: cmd.String("maintenance-principal"),
		WriterPrincipals:     cmd.StringSlice("writer-principal"),
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(cmd.App.Writer)
	if !cmd.Bool("json") {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(status); err != nil {
		return errors.New("POP_OUTPUT: cannot write diagnostic")
	}
	return nil
}
