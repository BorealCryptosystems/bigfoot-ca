// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/urfave/cli"
)

func mtcTrustCheckpointCommand() cli.Command {
	return cli.Command{
		Name: "mtc-trust-checkpoint", Usage: "check or submit a local MTC checkpoint proof to an existing generation",
		UsageText: "bigfoot certificate mtc-trust-checkpoint <packet> <config-state-file> <anchor-state-file> --instance-pin <file> --instance-pin-sha256 <digest> --log-number <number> (--preview | --apply)",
		Description: `The pinned generation must authorize the files source. Use a bounded,
canonical GenerationLiveEvidenceV1 package with one checkpoint and its
proofs, without a landmark. Preview is local and read-only. Apply repeats
all checks. Neither operation installs a policy or downloads any data.`,
		Flags: append(mtcGenerationIdentityFlags(),
			cli.BoolFlag{Name: "preview", Usage: "Validate only, using read-only state"},
			cli.BoolFlag{Name: "apply", Usage: "Submit the proof under the current trust generation"},
			cli.UintFlag{Name: "log-number", Usage: "Selected log number (1..65535)"},
			cli.StringFlag{Name: "crl-file", Usage: "Current DER CRL already anchored when required"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum size of each policy, pin and proof file"},
			cli.DurationFlag{Name: "generation-timeout", Value: 300 * time.Second, Usage: "Bound for proof processing in addition to native file-lock limits"},
		),
		Action: mtcTrustCheckpointAction,
	}
}

func mtcTrustCheckpointAction(ctx *cli.Context) (result error) {
	log := ctx.Uint("log-number")
	timeout := ctx.Duration("generation-timeout")
	if ctx.NArg() != 3 || ctx.Bool("preview") == ctx.Bool("apply") || log == 0 || log > 65535 || timeout <= 0 {
		return errors.New("mtc-trust-checkpoint requires a packet, two state paths, --log-number in 1..65535, a positive timeout and exactly one of --preview or --apply")
	}
	limit := ctx.Int64("max-policy-bytes")
	pin, err := readMTCGenerationPin(ctx, limit)
	if err != nil {
		return err
	}
	operation, stop := cautils.CommandContext()
	defer stop()
	operation, cancel := context.WithTimeout(operation, timeout)
	defer cancel()
	open := truststate.OpenGenerationFilesForInspection
	if ctx.Bool("apply") {
		open = truststate.OpenGenerationFilesForUse
	}
	state, err := open(operation, ctx.Args().Get(1), ctx.Args().Get(2), pin, int(limit), ctx.Duration("trust-lock-timeout"))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	selected, err := state.ReadGeneration(operation, time.Now().UTC())
	if err != nil {
		return err
	}
	if selected.Document.Continuity == nil || !selected.Document.AllowsSource("files") {
		return errors.New("checkpoint submission from files is not approved by this generation")
	}
	var crl []byte
	if selected.Document.Revocation == "crl" {
		crl, err = readRequiredGenerationCRL(ctx.String("crl-file"), int64(selected.Document.MaxCRLBytes))
		if err != nil {
			return err
		}
	} else if ctx.IsSet("crl-file") {
		return errors.New("--crl-file is not applicable to this generation")
	}
	view, err := state.OpenVerifier(operation, uint16(log), crl, time.Now().UTC())
	frozen := ctx.Bool("apply") && errors.Is(err, truststate.ErrDivergence)
	if err != nil && !frozen {
		return err
	}
	// The verifier captures local trust before the untrusted package is read.
	packet, err := readBoundedMTCFile(ctx.Args().First(), limit)
	if err != nil {
		return err
	}
	if frozen {
		return state.RecordFrozenCheckpoint(operation, uint16(log), crl, packet)
	}
	if ctx.Bool("preview") {
		if err := view.PreviewCheckpoint(operation, packet); err != nil {
			return err
		}
		_, err = fmt.Fprintln(ctx.App.Writer, "MTC checkpoint preview validated. No write.")
		return err
	}
	effect, err := view.SubmitCheckpointWithResult(operation, packet)
	return writeCheckpointOutcome(ctx.App.Writer, effect, err)
}

// An advanced head can accompany a failed observation. Preserve the
// diagnostic and never turn a rejected command into an accepted one.
func writeCheckpointOutcome(w io.Writer, effect truststate.CheckpointSubmission, err error) error {
	if err != nil {
		return err
	}
	switch effect {
	case truststate.HeadAdvanced:
		_, err = fmt.Fprintln(w, "MTC checkpoint accepted. Head advanced.")
	case truststate.HeadConfirmedSameSize:
		_, err = fmt.Fprintln(w, "MTC checkpoint accepted. Current head confirmed at the same size.")
	default:
		return truststate.ErrState
	}
	return err
}
