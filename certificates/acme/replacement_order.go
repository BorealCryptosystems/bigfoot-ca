// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
)

// ReplacementOrderStore persists the complete newOrder state and a unique
// predecessor reservation in one transaction. The caller validates the prior
// certificate and builds authorizations without persisting them first.
type ReplacementOrderStore interface {
	CreateOrderReplacing(ctx context.Context, order *Order,
		authorizations []*Authorization, replacesID string) error
	CreatePoPOrderReplacing(ctx context.Context, order *Order,
		authorizations []*Authorization, verifier [sha256.Size]byte,
		replacesID string) error
	ReleaseOrderReplacement(ctx context.Context, orderID string) error
}
