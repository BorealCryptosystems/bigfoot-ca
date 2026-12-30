// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"fmt"
	"math/big"

	"github.com/google/uuid"
)

// Validate the operator's explicit consumed-number evidence before creating
// any destination. A missing published list never establishes a zero bound.
func (p Plan) checkCRLBounds(snap *sourceSnapshot) error {
	seen := make(map[uuid.UUID]bool)
	for index, issuer := range p.Issuers {
		fail := func(reason string) error {
			return fmt.Errorf("conversion: Issuers[%d] (%s).Bound %s: %w",
				index, issuer.Generation, reason, ErrUnresolved)
		}
		if seen[issuer.Generation] {
			if issuer.Bound != "" || issuer.IDP != "" || len(issuer.Aliases) != 0 {
				return fail("must be specified only on the first path of a generation")
			}
			continue
		}
		seen[issuer.Generation] = true
		if issuer.Bound == "" {
			if issuer.IDP != "" || index == 0 && snap.CRL != nil {
				return fail("is required; use explicit zero only when no number was consumed")
			}
			continue
		}
		if len(issuer.Bound) > 48 {
			return fail("must be a canonical nonnegative integer of at most 159 bits")
		}
		bound, ok := new(big.Int).SetString(issuer.Bound, 10)
		if !ok || bound.Sign() < 0 || bound.BitLen() > 159 || bound.String() != issuer.Bound {
			return fail("must be a canonical nonnegative integer of at most 159 bits")
		}
		if index == 0 && snap.CRL != nil && bound.Cmp(big.NewInt(snap.CRL.Number)) < 0 {
			return fail("is below the stored signed CRL number")
		}
	}
	return nil
}
