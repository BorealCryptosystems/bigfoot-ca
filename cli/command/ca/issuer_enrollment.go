// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/urfave/cli"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
)

func issuerEnrollCommand() cli.Command {
	c := issuerLocalCommand("enroll", "reserve and sign a new issuer CSR with an existing key", "<enrollment.json>", issuerEnrollAction,
		cli.DurationFlag{Name: "timeout", EnvVar: step.IgnoreEnvVar, Value: 300 * time.Second, Usage: "Deadline checked between stages; cannot interrupt a synchronous provider call"})
	c.Description = `Stop all writers and retain the request ID, generation, public key,
subject and exact provider selection before signing. The manifest is local
operator input. The registry reserves the request before invoking the signer;
an uncertain attempt is never repeated, even with corrected credentials.
Read a completed request with issuer csr without reopening the key or manager.
No key is generated, root approved, chain imported or revision activated.
Output failure does not undo a durable CSR. Protect every input and ancestor
directory. A timeout is not proof that the signer had no effect.`
	return c
}

func issuerEnrollAction(ctx *cli.Context) error {
	if ctx.Duration("timeout") <= 0 {
		return errors.New("issuer: supply a positive enrollment timeout")
	}
	filename, err := filepath.Abs(ctx.Args().First())
	if err != nil {
		return errors.New("issuer: invalid enrollment manifest path")
	}
	s, cfg, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(context.Background(), ctx.Duration("timeout"))
	defer cancel()
	result, err := casdk.CreateIssuerCSR(bounded, s, filename)
	err = errors.Join(err, s.Close())
	if err != nil {
		return err
	}
	return issuerCSROutput(ctx, cfg.Site.Authority, *result)
}

func issuerCSRAction(ctx *cli.Context) error {
	id, err := uuid.Parse(ctx.Args().First())
	if err != nil || id == uuid.Nil || id.String() != ctx.Args().First() {
		return errors.New("issuer: supply a canonical nonzero enrollment UUID")
	}
	s, cfg, err := issuerOpen(ctx, 1)
	if err != nil {
		return err
	}
	request, csr, err := s.EnrollmentCSR(id)
	err = errors.Join(err, s.Close())
	if err != nil {
		return err
	}
	return issuerCSROutput(ctx, cfg.Site.Authority, casdk.IssuerEnrollmentResult{
		ID:         request.ID,
		Generation: request.Generation,
		KeyRef:     request.KeyRef,
		CSR:        csr,
	})
}

func issuerCSROutput(ctx *cli.Context, authority uuid.UUID, result casdk.IssuerEnrollmentResult) error {
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: result.CSR})
	if ctx.Bool("json") {
		return json.NewEncoder(ctx.App.Writer).Encode(struct {
			Authority  string `json:"authority"`
			ID         string `json:"id"`
			Generation string `json:"generation"`
			KeyRef     string `json:"keyRef"`
			SHA256     string `json:"sha256"`
			CSR        string `json:"csr"`
		}{
			Authority:  authority.String(),
			ID:         result.ID.String(),
			Generation: result.Generation.String(),
			KeyRef:     inventoryHex(result.KeyRef),
			SHA256:     inventoryHex(registry.Digest(sha256.Sum256(result.CSR))),
			CSR:        string(csr),
		})
	}
	_, err := ctx.App.Writer.Write(csr)
	return err
}
