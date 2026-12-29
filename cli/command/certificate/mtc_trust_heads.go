// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"errors"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/smallstep/nosql/database"
	"github.com/urfave/cli"
)

func mtcTrustHeadsCommand() cli.Command {
	return cli.Command{
		Name: "mtc-trust-heads", Usage: "export public durable MTC checkpoint heads without changing trust",
		UsageText: "bigfoot certificate mtc-trust-heads <config-state-file> <anchor-state-file> --instance-pin <file> --instance-pin-sha256 <digest>",
		Description: `Writes the bounded binary GenerationHeadsV1 format to standard output.
An interrupted installation remains interrupted; its dominant anchored heads
are exported without accepting certificates or completing metadata. Use
--new-instance with no state paths to describe a genuinely empty destination.
The export is public state, never validation evidence or transition approval.`,
		Flags: append(mtcGenerationIdentityFlags(),
			cli.BoolFlag{Name: "new-instance", Usage: "Export zero heads for a new instance without opening or creating any store"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum input policy/pin size in bytes"},
		),
		Action: mtcTrustHeadsAction,
	}
}

func mtcTrustHeadsAction(ctx *cli.Context) error {
	if ctx.Bool("new-instance") && ctx.NArg() != 0 || !ctx.Bool("new-instance") && ctx.NArg() != 2 {
		return errors.New("mtc-trust-heads requires two state paths, or --new-instance with no paths")
	}
	limit := ctx.Int64("max-policy-bytes")
	pin, err := readMTCGenerationPin(ctx, limit)
	if err != nil {
		return err
	}
	identity, err := pin.Identity()
	if err != nil {
		return err
	}
	heads := truststate.GenerationHeadsV1{Instance: identity}
	if !ctx.Bool("new-instance") {
		operation, stop := cautils.CommandContext()
		defer stop()
		heads, err = truststate.ReadGenerationFileHeads(operation, ctx.Args().Get(0), ctx.Args().Get(1),
			pin, int(limit), ctx.Duration("trust-lock-timeout"))
		if err != nil {
			return err
		}
	}
	data, err := truststate.EncodeGenerationHeads(heads, database.MaxBoundedGetValueBytes)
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
