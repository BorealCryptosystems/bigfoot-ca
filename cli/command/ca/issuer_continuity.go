// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"time"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func issuerContinuityCommand() cli.Command {
	flags := []cli.Flag{
		cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "Existing stopped registry site"},
		cli.StringFlag{Name: "registry-config", EnvVar: step.IgnoreEnvVar, Usage: "Independently retained public registry configuration"},
		cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm exclusive operator custody and that all writers are stopped"},
		cli.IntFlag{Name: "max-input-bytes", EnvVar: step.IgnoreEnvVar, Usage: "Positive byte limit for the complete dossier file"},
		cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between synchronous registry calls"},
		cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Print public references as JSON"},
	}
	return cli.Command{
		Name: "continuity", Usage: "prepare explicitly approved issuer DN continuity in a stopped registry",
		Description: `Inspect computes the target and scope before a proposal is supplied,
then the complete proposal's candidate digest. It does not approve evidence.
Prepare requires the SHA-256 of the exact independently reviewed dossier.
Authenticate the operator, external client reports and exclusion evidence;
nonzero hashes alone do not establish their provenance. Keep all files and
ancestors under operator control. No signing, network access, publication or
activation occurs. After an error or lost output, check the existing dossier.
Check is read-only and can reject stale evidence; it never repairs or replays.`,
		Subcommands: cli.Commands{
			{
				Name: "inspect", Usage: "compute public references without admitting evidence",
				UsageText: "bigfoot ca issuer continuity inspect <dossier.json> --offline --registry-dir <site> --registry-config <config.json> --max-input-bytes <bytes>",
				Flags:     flags, Action: command.ActionFunc(issuerContinuityInspectAction),
			},
			{
				Name: "prepare", Usage: "validate and archive the exact approved public dossier",
				UsageText: "bigfoot ca issuer continuity prepare <dossier.json> --offline --registry-dir <site> --registry-config <config.json> --max-input-bytes <bytes> --fingerprint <sha256>",
				Flags: append(append([]cli.Flag{}, flags...), cli.StringFlag{
					Name: "fingerprint", EnvVar: step.IgnoreEnvVar, Usage: "Independently approved lowercase SHA-256 of the complete dossier file",
				}),
				Action: command.ActionFunc(issuerContinuityPrepareAction),
			},
			{
				Name: "check", Usage: "read and revalidate the original archived dossier",
				UsageText: "bigfoot ca issuer continuity check <dossier.json> --offline --registry-dir <site> --registry-config <config.json> --max-input-bytes <bytes>",
				Flags:     flags, Action: command.ActionFunc(issuerContinuityCheckAction),
			},
		},
	}
}

func issuerContinuityInspectAction(ctx *cli.Context) error {
	return issuerContinuityRun(ctx, casdk.InspectIssuerContinuity)
}

func issuerContinuityCheckAction(ctx *cli.Context) error {
	return issuerContinuityRun(ctx, casdk.CheckIssuerContinuity)
}

func issuerContinuityPrepareAction(ctx *cli.Context) error {
	approved, err := issuerParseDigest(ctx.String("fingerprint"))
	if err != nil {
		return err
	}
	return issuerContinuityRun(ctx, func(call context.Context, store *registry.Store, file string, limit int) (casdk.IssuerContinuityInspection, error) {
		return casdk.PrepareIssuerContinuity(call, store, file, limit, approved)
	})
}

func issuerContinuityRun(ctx *cli.Context, operation func(context.Context, *registry.Store, string, int) (casdk.IssuerContinuityInspection, error)) error {
	if ctx.NArg() != 1 || !ctx.Bool("offline") || ctx.Duration("timeout") <= 0 ||
		ctx.Int("max-input-bytes") <= 0 || ctx.Int("max-input-bytes") >= math.MaxInt {
		return errors.New("issuer continuity: supply one dossier, --offline, a positive byte limit and timeout")
	}
	filename, err := filepath.Abs(ctx.Args().First())
	if err != nil {
		return errors.New("issuer continuity: invalid dossier path")
	}
	call, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	store, _, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	result, err := operation(call, store, filename, ctx.Int("max-input-bytes"))
	if err = errors.Join(err, store.Close()); err != nil {
		return fmt.Errorf("issuer continuity: operation failed; check the existing dossier before drawing conclusions about writes: %w", err)
	}
	output := struct {
		Document   string `json:"document"`
		Generation string `json:"generation"`
		Version    string `json:"version"`
		Chain      string `json:"chain"`
		Scope      string `json:"scope"`
		Candidate  string `json:"candidate,omitempty"`
	}{
		Document: inventoryHex(result.Document), Generation: result.Target.Generation.String(),
		Version: inventoryHex(result.Target.Version), Chain: inventoryHex(result.Target.Chain), Scope: inventoryHex(result.Scope),
	}
	if result.Candidate != nil {
		output.Candidate = inventoryHex(*result.Candidate)
	}
	if ctx.Bool("json") {
		err = json.NewEncoder(ctx.App.Writer).Encode(output)
	} else {
		_, err = fmt.Fprintf(ctx.App.Writer, "Document SHA-256 %s\nGeneration %s\nCertificate %s\nChain %s\nScope %s\nCandidate %s\n",
			output.Document, output.Generation, output.Version, output.Chain, output.Scope, output.Candidate)
	}
	if err != nil {
		return fmt.Errorf("issuer continuity: output failed for generation %s; use continuity check to read the existing dossier: %w", output.Generation, err)
	}
	return nil
}
