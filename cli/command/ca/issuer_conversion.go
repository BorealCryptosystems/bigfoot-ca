// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/conversion"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/urfave/cli"
)

func issuerConversionCommand() cli.Command {
	common := []cli.Flag{
		cli.BoolFlag{Name: "offline", EnvVar: step.IgnoreEnvVar, Usage: "Confirm exclusive local custody and that all source writers are stopped"},
		cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between stages, not inside synchronous copies or provider calls"},
	}
	manifest := append(append([]cli.Flag{}, common...), cli.IntFlag{
		Name: "max-input-bytes", EnvVar: step.IgnoreEnvVar, Usage: "Required positive maximum size of the complete JSON manifest in bytes",
	})
	return cli.Command{
		Name:  "conversion",
		Usage: "inspect and convert a stopped local 0.4.0 source into a new registry",
		Description: `All outputs are JSON. Seal computes an observation for independent pinning;
it does not attest that writers are stopped. Inspect reports the frozen inventory,
historical orders and selected provider reference, without approving a plan.
Apply requires the independently approved complete plan and an existing key's
possession proof. It never creates a CSR, key, certificate or CRL and does not
activate an issuer. No migration from 0.3.x or live store conversion is supported.
Keep every file and ancestor under exclusive operator control. Apply reserves
a new report outside the source, witness and target before conversion and syncs
the report before printing. An error can follow durable cutover: retain the
target, frozen evidence and report; never repeat conversion on that target or
reopen the old source for writing on the assumption that nothing happened.`,
		Subcommands: cli.Commands{
			{
				Name: "seal", Usage: "compute the frozen source file-set digest without opening a database driver",
				UsageText: "bigfoot ca issuer conversion seal <source> --offline --engine <engine> --max-files <count> --max-bytes <bytes>",
				Flags: append(append([]cli.Flag{}, common...),
					cli.StringFlag{Name: "engine", EnvVar: step.IgnoreEnvVar, Usage: "bbolt, badgerv1 or badgerv2"},
					cli.IntFlag{Name: "max-files", EnvVar: step.IgnoreEnvVar, Usage: "Positive file count ceiling"},
					cli.IntFlag{Name: "max-bytes", EnvVar: step.IgnoreEnvVar, Usage: "Positive physical byte ceiling"}),
				Action: command.ActionFunc(issuerConversionSealAction),
			},
			{
				Name: "inspect", Usage: "inspect a separately pinned source and key selection without changing the source",
				UsageText: "bigfoot ca issuer conversion inspect <manifest.json> --offline --max-input-bytes <bytes>",
				Flags:     manifest, Action: command.ActionFunc(issuerConversionInspectAction),
			},
			{
				Name: "apply", Usage: "convert an approved frozen inventory into a previously absent directory",
				UsageText: "bigfoot ca issuer conversion apply <manifest.json> --offline --max-input-bytes <bytes> --registry-dir <new-directory> --report <new-file>",
				Flags: append(append([]cli.Flag{}, manifest...),
					cli.StringFlag{Name: "registry-dir", EnvVar: step.IgnoreEnvVar, Usage: "Previously absent absolute target directory"},
					cli.StringFlag{Name: "report", EnvVar: step.IgnoreEnvVar, Usage: "New absolute public report file retained independently of the target"}),
				Action: command.ActionFunc(issuerConversionApplyAction),
			},
		},
	}
}

func issuerConversionContext(ctx *cli.Context) (context.Context, context.CancelFunc, error) {
	if ctx.NArg() != 1 || !ctx.Bool("offline") || ctx.Duration("timeout") <= 0 {
		return nil, nil, errors.New("issuer conversion: supply one input, --offline and a positive timeout")
	}
	call, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	return call, cancel, nil
}

func issuerConversionSealAction(ctx *cli.Context) error {
	call, cancel, err := issuerConversionContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	path, err := filepath.Abs(ctx.Args().First())
	if err != nil || !issuerInitOutputPath(path) || ctx.Int("max-files") <= 0 || ctx.Int("max-bytes") <= 0 {
		return errors.New("issuer conversion: invalid source or file limits")
	}
	engine := registry.Engine(ctx.String("engine"))
	if engine != registry.Bolt && engine != registry.BadgerV1 && engine != registry.BadgerV2 {
		return errors.New("issuer conversion: select bbolt, badgerv1 or badgerv2")
	}
	if err := call.Err(); err != nil {
		return err
	}
	seal, err := conversion.SourceSeal(path, engine, conversion.SourceLimits{
		MaxFiles: ctx.Int("max-files"), MaxBytes: ctx.Int("max-bytes"),
		// Sealing only reads physical files; no logical row is inspected.
		MaxRows: 1,
	})
	if err != nil || call.Err() != nil {
		return errors.Join(err, call.Err())
	}
	return json.NewEncoder(ctx.App.Writer).Encode(struct {
		Seal registry.Digest
	}{Seal: seal})
}

func issuerConversionInspectAction(ctx *cli.Context) error {
	call, cancel, err := issuerConversionContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	filename, err := filepath.Abs(ctx.Args().First())
	if err != nil || ctx.Int("max-input-bytes") <= 0 {
		return errors.New("issuer conversion: invalid manifest or input limit")
	}
	result, inspectErr := casdk.InspectIssuerConversion(call, filename, ctx.Int("max-input-bytes"))
	return errors.Join(inspectErr, json.NewEncoder(ctx.App.Writer).Encode(result))
}

func issuerConversionApplyAction(ctx *cli.Context) (err error) {
	call, cancel, err := issuerConversionContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	directory, output := ctx.String("registry-dir"), ctx.String("report")
	filename, err := filepath.Abs(ctx.Args().First())
	limit := ctx.Int("max-input-bytes")
	if err != nil || limit <= 0 || limit == math.MaxInt || !issuerInitOutputPath(directory) || !issuerInitOutputPath(output) {
		return errors.New("issuer conversion: supply absolute target/report paths and a positive input limit")
	}
	// This preliminary read protects the output placement. The SDK separately
	// validates the complete manifest. Local custody excludes concurrent edits.
	raw, err := issuerReadFile(filename, int64(limit))
	if err != nil {
		return err
	}
	defer clear(raw)
	var doc casdk.IssuerConversionFile
	if json.Unmarshal(raw, &doc) != nil || !issuerConversionOutside(directory, output) ||
		!issuerConversionOutside(doc.Source.Path, output) ||
		doc.Source.WitnessPath != "" && !issuerConversionOutside(doc.Source.WitnessPath, output) {
		return errors.New("issuer conversion: retain the report outside the source, witness and target")
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("issuer conversion: cannot reserve a new report")
	}
	info, statErr := f.Stat()
	writing, closed := false, false
	defer func() {
		if !closed && f.Close() != nil {
			err = errors.Join(err, errors.New("issuer conversion: cannot close report"))
		}
		if !writing && statErr == nil {
			current, readErr := os.Lstat(output)
			if readErr != nil || !os.SameFile(info, current) || current.Size() != 0 || os.Remove(output) != nil {
				err = errors.Join(err, errors.New("issuer conversion: cannot remove empty report reservation"))
			}
		}
	}()
	if statErr != nil || !info.Mode().IsRegular() {
		return errors.New("issuer conversion: invalid report file")
	}
	if runtime.GOOS != "windows" {
		parent, openErr := os.Open(filepath.Dir(output))
		if openErr != nil {
			return errors.New("issuer conversion: cannot synchronize report directory")
		}
		syncErr, closeErr := parent.Sync(), parent.Close()
		if syncErr != nil || closeErr != nil {
			return errors.New("issuer conversion: cannot synchronize report directory")
		}
	}
	result, conversionErr := casdk.ConvertIssuerRegistry(call, directory, filename, limit)
	writing = true
	writeErr := json.NewEncoder(f).Encode(result)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	closed = true
	if writeErr != nil || closeErr != nil {
		return errors.Join(conversionErr, errors.New("issuer conversion: report persistence failed; retain target and frozen evidence, do not repeat conversion"))
	}
	if conversionErr != nil {
		return conversionErr
	}
	return json.NewEncoder(ctx.App.Writer).Encode(result)
}

func issuerConversionOutside(directory, output string) bool {
	if !issuerInitOutputPath(directory) {
		return false
	}
	rel, err := filepath.Rel(directory, output)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
