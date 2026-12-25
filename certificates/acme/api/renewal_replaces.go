// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func validateReplacement(ctx context.Context, db acme.DB, acc *acme.Account,
	prov acme.Provisioner, requested []acme.Identifier, identifier string,
) (string, error) {
	if acc == nil {
		return "", acme.NewError(acme.ErrorMalformedType, "replacement certificate unavailable")
	}
	_, _, err := acme.CheckReplacement(ctx, db, acc.ID, prov, requested, identifier, acme.ReplacementOverlapAllowed(prov))
	if err != nil {
		return "", err
	}
	return identifier, nil
}
