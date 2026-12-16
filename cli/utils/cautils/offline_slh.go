// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"context"
	"crypto"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// RenewSLH runs the local authority's renewal or rekey policy after proving
// possession of the old certificate's key. chain is leaf DER followed by
// issuers, with an optional trusted root. The caller owns all input; the
// authority validates the chain and signer. replacementDER is nil for renew.
func (c *OfflineCA) RenewSLH(chain [][]byte, signer crypto.Signer,
	replacementDER []byte,
	limits composite.DERLimits,
) (*api.SignResponse, error) {
	if c == nil || c.authority == nil || len(chain) < 2 ||
		signer == nil || limits.MaxBytes <= 0 {
		return nil, errors.New("offline SLH CA is unavailable")
	}
	ctx := provisioner.NewContextWithMethod(context.Background(),
		provisioner.RenewMethod)
	issued, err := c.authority.RenewSLHOffline(ctx, chain, signer,
		replacementDER, limits)
	if err != nil {
		return nil, err
	}
	return compositeOfflineResponse(issued)
}
