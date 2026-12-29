// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/urfave/cli"
)

func inventoryMTCAction(ctx *cli.Context) error {
	if ctx.NArg() != 0 || ctx.String("mtc-config") == "" || ctx.Duration("timeout") <= 0 ||
		ctx.Int("max-read-rows") <= 0 || ctx.Int64("max-read-bytes") <= 0 || ctx.Int64("max-read-bytes") > 64<<20 {
		return errors.New("MTC inventory requires a configuration and positive bounded limits")
	}
	for _, flag := range []string{"registry-dir", "registry-config", "observations", "retire-key", "max-observation-bytes"} {
		if ctx.IsSet(flag) {
			return fmt.Errorf("--%s does not apply to MTC inventory", flag)
		}
	}
	now := time.Now().UTC()
	if ctx.IsSet("as-of") {
		var err error
		now, err = time.Parse(time.RFC3339Nano, ctx.String("as-of"))
		if err != nil {
			return errors.New("MTC inventory: invalid report instant")
		}
	}
	var cfg *config.Config
	err := inventoryInput(ctx.String("mtc-config"), config.MaxConfigurationFileSize, func(reader io.Reader) error {
		data, err := io.ReadAll(reader)
		if err != nil {
			return err
		}
		cfg, err = config.ParseConfigurationBytes(data, ctx.String("mtc-config"))
		if err != nil {
			return errors.New("MTC inventory configuration is invalid")
		}
		return nil
	})
	if err != nil {
		return err
	}
	ctxCall, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	report, err := ca.InspectMTCInventory(ctxCall, cfg, now, ctx.Int("max-read-rows"), ctx.Int64("max-read-bytes"), ctx.Duration("timeout"))
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(report)
	}
	if _, err := fmt.Fprintf(ctx.App.Writer, "MTC authority %s, CA ID %s, current log %d\nStored records only; no claim of current client acceptance or publication freshness.\n",
		report.Authority, report.CAID, report.CurrentLog); err != nil {
		return err
	}
	for _, log := range report.Logs {
		if _, err := fmt.Fprintf(ctx.App.Writer, "Log %d: %d entries, durable checkpoint %d, mirror %s, %d landmark records, pending checkpoint %t\n",
			log.Number, log.State.Size, log.DurableCheckpoint.Size, log.MirrorID, len(log.Landmarks), log.PendingCheckpoint); err != nil {
			return err
		}
	}
	return nil
}
