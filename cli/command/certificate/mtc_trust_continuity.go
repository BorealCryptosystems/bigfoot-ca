// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/smallstep/nosql/database"
	"github.com/urfave/cli"
)

func mtcTrustContinuityCommand() cli.Command {
	return cli.Command{
		Name: "mtc-trust-continuity", Usage: "build public continuity evidence from a stopped MTC authority journal",
		UsageText: "bigfoot certificate mtc-trust-continuity <destination-heads> <candidate-policy> --ca-config <file> --checkpoint-references <file>",
		Description: `Stop every writer of the source store and control its paths.
Writes canonical public evidence to standard output. Existing checkpoints and
their cosignatures are supplied in a GenerationEvidenceV1 envelope bound to the
exact candidate; paths are rebuilt from the real journal. No key is loaded,
certificate issued, or trust installed. This is not independent approval.
An empty replacement requires neither a source configuration nor references
and produces empty output. Native store opening may recover its internal log.`,
		Flags: []cli.Flag{
			cli.StringFlag{Name: "ca-config", Usage: "Explicit configuration of the stopped source authority"},
			cli.StringFlag{Name: "checkpoint-references", Usage: "Bounded canonical GenerationEvidenceV1 envelope containing the reference checkpoints and signed notes"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum policy and evidence size in bytes"},
			cli.DurationFlag{Name: "generation-timeout", Value: 300 * time.Second, Usage: "Supervision bound; storage calls retain their driver I/O bounds"},
		},
		Action: mtcTrustContinuityAction,
	}
}

func mtcTrustContinuityAction(ctx *cli.Context) error {
	limit := ctx.Int64("max-policy-bytes")
	if ctx.NArg() != 2 || !validMTCGenerationLimit(limit) || ctx.Duration("generation-timeout") <= 0 {
		return errors.New("mtc-trust-continuity requires destination heads, candidate policy and positive supported bounds")
	}
	headsBytes, err := readBoundedMTCFile(ctx.Args().Get(0), database.MaxBoundedGetValueBytes)
	if err != nil {
		return err
	}
	heads, err := truststate.DecodeGenerationHeads(headsBytes, database.MaxBoundedGetValueBytes)
	if err != nil {
		return err
	}
	payload, err := readBoundedMTCFile(ctx.Args().Get(1), limit)
	if err != nil {
		return err
	}
	var references []byte
	if path := ctx.String("checkpoint-references"); path != "" {
		references, err = readBoundedMTCFile(path, limit)
		if err != nil {
			return err
		}
	}
	var cfg *config.Config
	if path := ctx.String("ca-config"); path != "" {
		cfg, err = config.LoadConfiguration(path)
		if err != nil {
			return errors.New("source authority configuration unavailable")
		}
	}
	operation, stop := cautils.CommandContext()
	defer stop()
	operation, cancel := context.WithTimeout(operation, ctx.Duration("generation-timeout"))
	defer cancel()
	data, err := ca.BuildConfiguredMTCGenerationContinuity(operation, cfg, heads, payload, references, time.Now().UTC(), int(limit))
	if err != nil {
		return err
	}
	n, err := ctx.App.Writer.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}
