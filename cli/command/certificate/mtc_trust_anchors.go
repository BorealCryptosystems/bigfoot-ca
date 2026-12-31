// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/urfave/cli"
)

func mtcTrustAnchorsCommand() cli.Command {
	return cli.Command{
		Name:      "mtc-trust-anchors",
		Usage:     "inspect exact TLS anchor IDs retained by a current MTC trust generation",
		UsageText: "bigfoot certificate mtc-trust-anchors <config-state-file> <anchor-state-file> --instance-pin <file> --instance-pin-sha256 <digest> --log-number <number>",
		Description: `Prints public JSON with the policy version, digest, CA ID and exact
landmark anchor IDs (hexadecimal). Expired or removed landmarks are excluded.
This is a local snapshot, not reusable authorization or a TLS configuration
updater. Runtime integrations must retain the live generation verifier for
peer validation. The command opens existing stores read-only through nosql;
it does not acquire proofs, repair state or contact any endpoint.`,
		Flags: append(mtcGenerationIdentityFlags(),
			cli.UintFlag{Name: "log-number", Usage: "Selected log number (1..65535)"},
			cli.StringFlag{Name: "crl-file", Usage: "Current DER CRL already anchored in the generation, when required"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum policy and pin input bytes"},
		),
		Action: mtcTrustAnchorsAction,
	}
}

func mtcTrustAnchorsAction(ctx *cli.Context) (result error) {
	if ctx.NArg() != 2 || ctx.Uint("log-number") == 0 || ctx.Uint("log-number") > 65535 {
		return errors.New("mtc-trust-anchors requires two state paths and --log-number in 1..65535")
	}
	limit := ctx.Int64("max-policy-bytes")
	pin, err := readMTCGenerationPin(ctx, limit)
	if err != nil {
		return err
	}
	operation, stop := cautils.CommandContext()
	defer stop()
	state, err := truststate.OpenGenerationFilesForInspection(operation, ctx.Args().Get(0), ctx.Args().Get(1),
		pin, int(limit), ctx.Duration("trust-lock-timeout"))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	snapshot, err := state.ReadGeneration(operation, time.Now().UTC())
	if err != nil {
		return err
	}
	var crl []byte
	if snapshot.Document.Revocation == "crl" {
		crl, err = readRequiredGenerationCRL(ctx.String("crl-file"), int64(snapshot.Document.MaxCRLBytes))
		if err != nil {
			return err
		}
	} else if ctx.IsSet("crl-file") {
		return errors.New("--crl-file is not applicable to this generation")
	}
	view, err := state.OpenVerifier(operation, uint16(ctx.Uint("log-number")), crl, time.Now().UTC())
	if err != nil {
		return err
	}
	announcement, err := view.Announcement(operation, time.Now().UTC())
	if err != nil {
		return err
	}
	output := struct {
		Version   uint64   `json:"version"`
		Digest    string   `json:"policySHA256"`
		CAID      string   `json:"caId"`
		LogNumber uint16   `json:"logNumber"`
		IDs       []string `json:"trustAnchorIds"`
	}{Version: announcement.Version, Digest: hex.EncodeToString(announcement.Digest[:]),
		CAID: hex.EncodeToString(announcement.CAID), LogNumber: announcement.LogNumber,
		IDs: make([]string, 0, len(announcement.TrustAnchorIDs))}
	for _, id := range announcement.TrustAnchorIDs {
		output.IDs = append(output.IDs, hex.EncodeToString(id))
	}
	data, err := json.Marshal(output)
	if err != nil {
		return err
	}
	if err := view.Current(operation, time.Now().UTC()); err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := ctx.App.Writer.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}
