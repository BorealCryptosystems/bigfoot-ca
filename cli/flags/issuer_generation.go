// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package flags

import (
	"errors"

	"github.com/google/uuid"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// CertificatePopulation selects an existing group for initial X.509 issuance.
var CertificatePopulation = cli.StringSliceFlag{
	Name:  "population",
	Usage: "Choose an authorized certificate group by exact name. Requires a JWK token bound to that group and the exact CSR. Omit for the CA default.",
}

// ParseIssuerSelection keeps generation and group independent. A present
// option cannot be empty or repeated, even when the other option is absent.
func ParseIssuerSelection(ctx *cli.Context) (generation, group *string, err error) {
	generation, err = ParseIssuerGeneration(ctx)
	if err != nil || !ctx.IsSet("population") {
		return generation, nil, err
	}
	input, ok := ctx.Generic("population").(*cli.StringSlice)
	if !ok || input == nil || len(input.Value()) != 1 {
		return nil, nil, errors.New("--population must be provided exactly once")
	}
	name := input.Value()[0]
	if !registry.ValidGroupName(name) {
		return nil, nil, errors.New("--population requires a valid certificate group name")
	}
	return generation, &name, nil
}

// IssuerGeneration selects a generation for an initial native issuance.
var IssuerGeneration = cli.StringSliceFlag{
	Name:  "issuer-generation",
	Usage: "Select one online issuer generation by canonical UUID, without repeating this option; requires a JWK token bound to this selection and the exact CSR.",
}

// ParseIssuerGeneration distinguishes omission from an explicitly empty flag.
// It validates syntax only; the CA authorizes the generation and the signed CSR.
func ParseIssuerGeneration(ctx *cli.Context) (*string, error) {
	if !ctx.IsSet("issuer-generation") {
		return nil, nil
	}
	// The convenience StringSlice accessor removes an empty default value,
	// hiding an explicitly empty occurrence followed by another selection.
	// Read the actual occurrences so neither ambiguity can be normalized away.
	input, ok := ctx.Generic("issuer-generation").(*cli.StringSlice)
	if !ok || input == nil {
		return nil, errors.New("--issuer-generation has an invalid flag representation")
	}
	values := input.Value()
	if len(values) != 1 {
		return nil, errors.New("--issuer-generation must be provided exactly once")
	}
	value := values[0]
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil || id.String() != value {
		return nil, errors.New("--issuer-generation requires a canonical nonzero UUID")
	}
	return &value, nil
}
