// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func issuerRefreshCommand() cli.Command {
	return cli.Command{
		Name:      "refresh-crls",
		Usage:     "maintain CRLs for the pinned issuer revision in a stopped local registry",
		UsageText: "bigfoot ca issuer refresh-crls <issuer-runtime.json> --offline --ca-config <ca.json> [--timeout <duration>] [--json]",
		Description: `Stop all writers and protect the configuration, signer files and
their ancestors. The same pinned revision, stored policies, provider selection,
proof of possession and local distribution binding as startup are checked.
Due lists are published once; retained DER is read back without signing again.
An unknown signing result is refused. Fresh complete lists are left unchanged.
No listener is started, no CRL URL is contacted, and no revision is activated.
An error may follow a durable publication: inspect the existing state. Startup
still refuses incomplete publication rather than performing this maintenance.`,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "ca-config", EnvVar: step.IgnoreEnvVar, Usage: "Operator-controlled CA configuration with the exact issuer selection"},
			cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm all writers are stopped and local paths are operator-controlled"},
			cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Return the verified revision number and candidate SHA-256 as JSON"},
			cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline for maintenance; synchronous provider calls may finish later"},
		},
		Action: command.ActionFunc(issuerRefreshAction),
	}
}

func issuerRefreshAction(ctx *cli.Context) error {
	if ctx.NArg() != 1 || !ctx.Bool("offline") || ctx.String("ca-config") == "" || ctx.Duration("timeout") <= 0 {
		return errors.New("issuer: supply one runtime manifest, --offline, --ca-config and a positive timeout")
	}
	cfg, err := issuerRevisionConfiguration(ctx.String("ca-config"))
	if err != nil {
		return err
	}
	filename, err := filepath.Abs(ctx.Args().First())
	if err != nil {
		return errors.New("issuer: invalid runtime manifest path")
	}
	bounded, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	revision, err := casdk.RefreshIssuerCRLs(bounded, cfg, filename)
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Revision  uint64 `json:"revision"`
			Candidate string `json:"candidate"`
		}{Revision: revision.Number, Candidate: fmt.Sprintf("%x", revision.Candidate)})
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "CRL maintenance completed for revision %d candidate %x.\n", revision.Number, revision.Candidate)
	return err
}
