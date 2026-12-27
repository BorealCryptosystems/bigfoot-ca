// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/google/uuid"
	"github.com/urfave/cli"
)

func revokeIssuanceReference(ctx *cli.Context) (string, error) {
	values := ctx.StringSlice("issuance-id")
	if len(values) == 0 && !ctx.IsSet("issuance-id") {
		return "", nil
	}
	if len(values) != 1 {
		return "", errors.New("supply exactly one --issuance-id")
	}
	id, err := uuid.Parse(values[0])
	if err != nil || id == uuid.Nil || id.String() != values[0] {
		return "", errors.New("--issuance-id requires a canonical nonzero UUID")
	}
	if ctx.Bool("offline") || ctx.IsSet("acme") || ctx.IsSet("acme-account-file") || ctx.IsSet("acme-account-password-file") {
		return "", errors.New("--issuance-id requires native online revocation")
	}
	return id.String(), nil
}

func reportRevocationReference(ctx *cli.Context, response *api.RevokeResponse) error {
	expected, err := revokeIssuanceReference(ctx)
	if err != nil {
		return err
	}
	if response.IssuanceID == "" && response.Published == nil && expected == "" {
		return nil
	}
	id, err := uuid.Parse(response.IssuanceID)
	if err != nil || id == uuid.Nil || id.String() != response.IssuanceID || response.Published == nil ||
		expected != "" && expected != id.String() {
		return errors.New("revocation recording unconfirmed: invalid issuance observation; do not resubmit")
	}
	if ctx.Bool("json") {
		return nil
	}
	if _, err := fmt.Fprintf(ctx.App.Writer, "Issuance %s. Server reports CRL publication: %t.\n", id, *response.Published); err != nil {
		return errors.Join(errors.New("revocation recorded but reference output failed; do not resubmit"), err)
	}
	return nil
}
