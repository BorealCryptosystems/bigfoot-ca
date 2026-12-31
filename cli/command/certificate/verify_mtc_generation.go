// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/urfave/cli"
)

func mtcGenerationVerifyFlags() []cli.Flag {
	return append(mtcGenerationIdentityFlags(),
		cli.BoolFlag{Name: "generation", Usage: "Verify against an existing coherent new-format trust generation without network or writes"},
		cli.UintFlag{Name: "log-number", Usage: "Nonzero log number selected under the pinned CA instance (1..65535)"},
		cli.StringFlag{Name: "crl-file", Usage: "Current DER CRL already anchored by explicit acquisition; verify never updates it"},
	)
}

func verifyMTCGeneration(ctx *cli.Context, payload []byte, limit int) (result error) {
	representation := ctx.String("representation")
	if representation != "standalone" && representation != "landmark-relative" {
		return errors.New("invalid MTC certificate representation")
	}
	logNumber := ctx.Uint("log-number")
	if logNumber == 0 || logNumber > 65535 {
		return errors.New("generation verification requires --log-number in 1..65535")
	}
	pin, err := readMTCGenerationPin(ctx, int64(limit))
	if err != nil {
		return err
	}
	operation, stop := cautils.CommandContext()
	defer stop()
	state, err := truststate.OpenGenerationFilesForInspection(operation, ctx.String("trust-state-config"),
		ctx.String("trust-state-anchor"), pin, limit, ctx.Duration("trust-lock-timeout"))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	snapshot, err := state.ReadGeneration(operation, time.Now().UTC())
	if err != nil {
		return err
	}
	if snapshot.Digest != sha256.Sum256(payload) {
		return errors.New("supplied generation policy differs from the active durable document")
	}
	var crl []byte
	if snapshot.Document.Revocation == "crl" {
		crl, err = readRequiredGenerationCRL(ctx.String("crl-file"), int64(snapshot.Document.MaxCRLBytes))
		if err != nil {
			return err
		}
	} else if ctx.IsSet("crl-file") {
		return errors.New("--crl-file is not applicable to a not-required revocation policy")
	}
	view, err := state.OpenVerifier(operation, uint16(logNumber), crl, time.Now().UTC())
	if err != nil {
		return err
	}
	policy, err := view.CurrentPolicy(operation, time.Now().UTC())
	if err != nil {
		return err
	}
	encoded, der, err := readMTCProof(ctx.Args().First(), ctx.Int64("max-input-bytes"), policy.Certificate, representation == "landmark-relative")
	if err != nil {
		return err
	}
	if representation == "standalone" {
		_, err = view.VerifyStandalone(operation, der, time.Now().UTC())
		return err
	}
	_, landmark, err := view.VerifyLandmarkRelative(operation, der, time.Now().UTC())
	if err != nil {
		return err
	}
	if encoded[0] != 0x30 {
		block, _ := pem.Decode(encoded)
		if block != nil && block.Type == "CERTIFICATE PROPERTIES" {
			expected, err := transport.LandmarkPropertiesPEM(pin.CAID, uint16(logNumber), landmark.Number)
			if err != nil || !bytes.Equal(pem.EncodeToMemory(block), expected) {
				return errors.New("MTC properties differ from the generation's retained landmark")
			}
		}
	}
	return view.Current(operation, time.Now().UTC())
}
