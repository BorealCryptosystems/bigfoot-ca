// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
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

func issuerRestoreCommand() cli.Command {
	return cli.Command{
		Name:      "restore",
		Usage:     "restore a coherent frozen registry into a new private directory",
		UsageText: "bigfoot ca issuer restore <archive-directory> --offline --registry-dir <new-directory> --registry-config <file> --inventory <file> --seal <sha256> --max-rows <count> --max-files <count> --max-bytes <bytes> --max-scopes <count> --max-open <count> [--timeout <duration>] [--json]",
		Description: `Stop all writers, retain the original and restore every participating
store from the same coherent freeze. Paths and their ancestors must remain
under exclusive operator control. The target must not exist. Supply the
canonical frozen.json inventory and its independently protected latest seal.
The seal does not establish that no later PKI effects occurred; do not start a
copy if that condition is unknown. External keys are not part of this archive.
This one operation verifies and installs the copy. It neither resumes a failed
restore nor contacts a signer, republishes a CRL or replays a PKI effect.
Known results, uncertainty and consumed identifiers remain durable. Incomplete
owned output is removed on failure where filesystem access permits. A crash or
cleanup error can leave an unusable partial target; it is never resumed.
Output failure does not invalidate a completed installation. Inspect it with
the pinned registry configuration instead of repeating the restore. All five
bounds are required; timeout is a supervision bound, not a performance promise.`,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "New private registry destination; must not exist"},
			cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "Independently retained canonical public registry configuration"},
			cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm all writers are stopped and paths are operator-controlled"},
			cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Write the installed public registry configuration as JSON"},
			cli.StringFlag{Name: "inventory", EnvVar: step.IgnoreEnvVar, Usage: "Canonical public frozen.json inventory retained with the backup"},
			cli.StringFlag{Name: "seal", EnvVar: step.IgnoreEnvVar, Usage: "Independently protected lowercase SHA-256 of the latest coherent frozen inventory"},
			cli.IntFlag{Name: "max-rows", EnvVar: step.IgnoreEnvVar, Usage: "Maximum registry rows"},
			cli.IntFlag{Name: "max-files", EnvVar: step.IgnoreEnvVar, Usage: "Maximum auxiliary store files"},
			cli.Int64Flag{Name: "max-bytes", EnvVar: step.IgnoreEnvVar, Usage: "Maximum encoded bytes per registry or auxiliary snapshot"},
			cli.IntFlag{Name: "max-scopes", EnvVar: step.IgnoreEnvVar, Usage: "Maximum CRL scopes"},
			cli.IntFlag{Name: "max-open", EnvVar: step.IgnoreEnvVar, Usage: "Maximum unfinished operation records"},
			cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between installation steps; synchronous store calls may finish later"},
		},
		Action: command.ActionFunc(issuerRestoreAction),
	}
}

func issuerRestoreAction(ctx *cli.Context) error {
	limits := registry.RecoveryLimits{
		MaxRows: ctx.Int("max-rows"), MaxFiles: ctx.Int("max-files"),
		MaxBytes: ctx.Int64("max-bytes"), MaxScopes: ctx.Int("max-scopes"),
		MaxOpen: ctx.Int("max-open"),
	}
	if limits.MaxRows <= 0 || limits.MaxFiles <= 0 || limits.MaxBytes <= 0 ||
		limits.MaxScopes <= 0 || limits.MaxOpen <= 0 || ctx.Duration("timeout") <= 0 {
		return errors.New("issuer: restore requires five positive limits and a positive timeout")
	}
	cfg, err := issuerLocalConfiguration(ctx, 1)
	if err != nil {
		return err
	}
	seal, err := issuerParseDigest(ctx.String("seal"))
	if err != nil {
		return err
	}
	raw, err := issuerReadFile(ctx.String("inventory"), 2<<20)
	if err != nil {
		return err
	}
	defer clear(raw)
	var inventory registry.FrozenInventory
	if json.Unmarshal(raw, &inventory) != nil {
		return errors.New("issuer: invalid frozen inventory")
	}
	canonical, err := json.Marshal(inventory)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return errors.New("issuer: use the canonical frozen inventory JSON representation")
	}
	if inventory.Config != cfg || inventory.Digest() != seal {
		return errors.New("issuer: frozen inventory does not match the pinned configuration and latest seal")
	}
	deadline, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	installed, err := registry.RestoreBackup(deadline, ctx.Args().First(), ctx.String("registry-dir"), inventory, seal, limits)
	if err != nil {
		if installed != (registry.Config{}) {
			return fmt.Errorf("issuer: installation completed; inspect it before further action: %w", err)
		}
		return err
	}
	if ctx.Bool("json") {
		err = json.NewEncoder(ctx.App.Writer).Encode(installed)
	} else {
		_, err = fmt.Fprintf(ctx.App.Writer, "Authority %s\nEpoch %d\nRegistry restored. Original retained; no PKI effect replayed.\n", installed.Site.Authority, installed.Epoch)
	}
	if err != nil {
		return fmt.Errorf("issuer: installation completed but output failed; inspect it before further action: %w", err)
	}
	return nil
}
