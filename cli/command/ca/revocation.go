// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	sdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func revocationCommand() cli.Command {
	endpoint, root, cfg := flags.CaURL, flags.Root, flags.CaConfig
	endpoint.EnvVar, root.EnvVar, cfg.EnvVar = step.IgnoreEnvVar, step.IgnoreEnvVar, step.IgnoreEnvVar
	cfg.Value = ""
	cfg.Usage = "Explicit path to the local ca.json for --offline"
	return cli.Command{Name: "revocation", Usage: "inspect durable revocation decisions", Subcommands: cli.Commands{
		{Name: "status", Usage: "read one scoped revocation and publication status", Action: command.ActionFunc(revocationStatusAction),
			UsageText:   "bigfoot ca revocation status <decimal-serial> --authority-id <id> --issuer-sha256 <hex> [--json] [--offline --ca-config <file>]",
			Description: "Online reads require an authenticated super administrator. Stop writers before an offline read. NOT_REVOKED_IN_STORE only describes the consulted decision store. PUBLISHED identifies a current verified issuer CRL, not every downstream cache.",
			Flags: []cli.Flag{
				cli.StringFlag{Name: "authority-id", Usage: "Logical authority ID, or the zero UUID if unassigned"},
				cli.StringFlag{Name: "issuer-sha256", Usage: "Lowercase SHA-256 of the issuer certificate DER"},
				cli.BoolFlag{Name: "json", Usage: "Write the scoped report as JSON"},
				endpoint, root, flags.Context, flags.AdminCert, flags.AdminKey, flags.AdminSubject, flags.AdminProvisioner, flags.AdminPasswordFile, cfg, flags.Offline,
			}},
	}}
}

func revocationStatusAction(ctx *cli.Context) error {
	query := authority.RevocationQuery{AuthorityID: ctx.String("authority-id"), IssuerSHA256: ctx.String("issuer-sha256"), Serial: ctx.Args().First()}
	if ctx.NArg() != 1 || query.Validate() != nil {
		return errors.New("supply one positive decimal serial, --authority-id and --issuer-sha256")
	}
	var result *authority.RevocationReport
	var err error
	if ctx.Bool("offline") {
		if !ctx.IsSet("ca-config") {
			return errors.New("offline status requires --ca-config")
		}
		for _, name := range []string{"ca-url", "root", "admin-cert", "admin-key", "admin-password-file", "admin-subject", "admin-provisioner", "client-cert", "client-key"} {
			if ctx.IsSet(name) {
				return errors.New("offline status cannot use online credentials or endpoints")
			}
		}
		cfg, e := config.LoadConfiguration(ctx.String("ca-config"))
		if e != nil {
			return errors.New("cannot load authority configuration")
		}
		result, err = sdk.RevocationStatusOffline(cfg, query)
	} else {
		if ctx.IsSet("ca-config") {
			return errors.New("--ca-config requires --offline")
		}
		if ctx.String("admin-cert") == "" || ctx.String("admin-key") == "" {
			return errors.New("supply an existing administrator credential for read-only status")
		}
		client, e := cautils.NewAdminClient(ctx)
		if e != nil {
			return errors.New("administrative client unavailable")
		}
		result, err = client.RevocationStatus(context.Background(), query)
	}
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(result)
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Serial %s, issuer %s, status %s\n", result.Serial, result.IssuerSHA256, result.State)
	if err == nil && result.Publication != nil {
		_, err = fmt.Fprintf(ctx.App.Writer, "Verified CRL %s, serial present %t\n", result.Publication.Number, result.Publication.Present)
	}
	return err
}
