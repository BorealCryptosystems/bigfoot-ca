// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package flags

import (
	"errors"

	"github.com/google/uuid"
	"github.com/urfave/cli"
)

// IssuerGeneration selects a generation for an initial native issuance.
var IssuerGeneration = cli.StringFlag{
	Name:  "issuer-generation",
	Usage: "Select an online issuer generation by canonical UUID; requires a JWK token bound to this selection and the exact CSR.",
}

// ParseIssuerGeneration distinguishes omission from an explicitly empty flag.
// It validates syntax only; the CA authorizes the generation and the signed CSR.
func ParseIssuerGeneration(ctx *cli.Context) (*string, error) {
	if !ctx.IsSet("issuer-generation") {
		return nil, nil
	}
	value := ctx.String("issuer-generation")
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil || id.String() != value {
		return nil, errors.New("--issuer-generation requires a canonical nonzero UUID")
	}
	return &value, nil
}
