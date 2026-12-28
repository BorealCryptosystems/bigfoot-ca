// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func issuerBackupCommand() cli.Command {
	return cli.Command{
		Name:      "backup",
		Usage:     "freeze a stopped local registry into a new private archive",
		UsageText: "bigfoot ca issuer backup <archive-directory> --offline --registry-dir <directory> --registry-config <file> --max-rows <count> --max-files <count> --max-bytes <bytes> --max-scopes <count> --max-open <count> [--timeout <duration>] [--json]",
		Description: `Stop all writers, including auxiliary stores, and keep source and
destination ancestors under exclusive operator control. The destination must
not exist and must be outside the source. Both paths must be absolute, clean
and free of symbolic links. No key is opened and no network call is made.
All five positive bounds are required and apply to the existing registry
snapshot. The archive may contain protected records: restrict access and
protect the returned public inventory and seal independently. It contains no
startup marker and is not a runnable copy or a backup of external keys.
On failure, incomplete owned output is removed; an existing or completed
archive is preserved. A failed output does not invalidate a completed archive.
Its frozen.json retains the inventory. This command never restores or replays
an operation. The timeout is a supervision bound, not a performance promise.`,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "Existing stopped local registry site"},
			cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "Independently retained canonical public registry configuration"},
			cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm all writers are stopped and paths are operator-controlled"},
			cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Write the public inventory and SHA-256 seal as JSON"},
			cli.IntFlag{Name: "max-rows", EnvVar: step.IgnoreEnvVar, Usage: "Maximum registry rows"},
			cli.IntFlag{Name: "max-files", EnvVar: step.IgnoreEnvVar, Usage: "Maximum auxiliary store files"},
			cli.Int64Flag{Name: "max-bytes", EnvVar: step.IgnoreEnvVar, Usage: "Maximum encoded bytes per registry or auxiliary snapshot"},
			cli.IntFlag{Name: "max-scopes", EnvVar: step.IgnoreEnvVar, Usage: "Maximum CRL scopes"},
			cli.IntFlag{Name: "max-open", EnvVar: step.IgnoreEnvVar, Usage: "Maximum unfinished operation records"},
			cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between snapshot steps; synchronous store calls may finish later"},
		},
		Action: command.ActionFunc(issuerBackupAction),
	}
}

func issuerBackupAction(ctx *cli.Context) error {
	limits := registry.RecoveryLimits{
		MaxRows: ctx.Int("max-rows"), MaxFiles: ctx.Int("max-files"),
		MaxBytes: ctx.Int64("max-bytes"), MaxScopes: ctx.Int("max-scopes"),
		MaxOpen: ctx.Int("max-open"),
	}
	if limits.MaxRows <= 0 || limits.MaxFiles <= 0 || limits.MaxBytes <= 0 ||
		limits.MaxScopes <= 0 || limits.MaxOpen <= 0 || ctx.Duration("timeout") <= 0 {
		return errors.New("issuer: backup requires five positive limits and a positive timeout")
	}
	cfg, err := issuerLocalConfiguration(ctx, 1)
	if err != nil {
		return err
	}
	deadline, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	inventory, err := registry.FreezeBackup(deadline, ctx.String("registry-dir"), ctx.Args().First(), cfg, limits)
	if err != nil {
		return err
	}
	seal := inventoryHex(inventory.Digest())
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Inventory registry.FrozenInventory `json:"inventory"`
			SHA256    string                   `json:"sha256"`
		}{Inventory: inventory, SHA256: seal})
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Authority %s\nEpoch %d\nInventory SHA-256 %s\nRows %d\nProtect the archive and retain its inventory and seal independently.\n",
		cfg.Site.Authority, cfg.Epoch, seal, inventory.Rows)
	return err
}
