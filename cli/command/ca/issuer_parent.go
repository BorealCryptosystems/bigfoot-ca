// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func issuerParentCommand() cli.Command {
	return issuerLocalCommand("parent-status", "verify and record a signed parent CRL for an archived issuer path", "<parent.crl>", issuerParentAction,
		cli.StringFlag{Name: "generation", EnvVar: step.IgnoreEnvVar, Usage: "Canonical issuer generation UUID"},
		cli.StringFlag{Name: "version", EnvVar: step.IgnoreEnvVar, Usage: "Lowercase SHA-256 of the archived issuer certificate"},
		cli.StringFlag{Name: "chain", EnvVar: step.IgnoreEnvVar, Usage: "Exact lowercase SHA-256 chain reference returned by import"},
		cli.Uint64Flag{Name: "max-age-seconds", EnvVar: step.IgnoreEnvVar, Usage: "Required explicit observation age limit; zero selects recorded-status mode"})
}

func issuerParentAction(ctx *cli.Context) (err error) {
	var path registry.Path
	path.Generation, err = uuid.Parse(ctx.String("generation"))
	if err != nil || path.Generation == uuid.Nil || path.Generation.String() != ctx.String("generation") || !ctx.IsSet("max-age-seconds") {
		return errors.New("issuer: supply a canonical generation and explicit --max-age-seconds")
	}
	if path.Version, err = issuerParseDigest(ctx.String("version")); err != nil {
		return err
	}
	if path.Chain, err = issuerParseDigest(ctx.String("chain")); err != nil {
		return err
	}
	// Twice the DER bound accommodates PEM base64 and line separators.
	raw, err := issuerReadFile(ctx.Args().First(), 2*composite.MaxCompositeCRLDERBytes)
	if err != nil {
		return err
	}
	defer clear(raw)
	der := raw
	if bytes.HasPrefix(raw, []byte("-----BEGIN X509 CRL-----")) {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(raw, []byte("-----BEGIN")) != 1 {
			return errors.New("issuer: expected one parent CRL without PEM headers or extra data")
		}
		der = block.Bytes
	}
	if len(der) > composite.MaxCompositeCRLDERBytes {
		return errors.New("issuer: parent CRL exceeds the size limit")
	}
	s, _, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	err = s.RecordParent(path, der, time.Now().UTC(), ctx.Uint64("max-age-seconds"))
	var evidence registry.ParentEvidence
	if err == nil {
		evidence, _, err = s.ParentStatus(path)
	}
	err = errors.Join(err, s.Close())
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(evidence)
	}
	_, err = fmt.Fprintf(ctx.App.Writer, "Recorded signed parent status for generation %s certificate %x; no activation.\n", path.Generation, path.Version)
	return err
}
