// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"errors"
)

// The optional observer returns the persisted state, including a concurrent
// terminal transition. ErrNotFound alone leaves another finalization format
// eligible for its existing checks; other failures retain their diagnostic.
func (o *Order) refreshClassicProcessing(ctx context.Context, db DB) (bool, error) {
	observer, ok := db.(interface {
		RefreshClassicProcessingV3(context.Context, string, string, string) (*Order, error)
	})
	if !ok {
		return false, nil
	}
	fresh, err := observer.RefreshClassicProcessingV3(ctx, o.ID, o.AccountID, o.ProvisionerID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if fresh == nil || fresh.ID != o.ID || fresh.AccountID != o.AccountID ||
		fresh.ProvisionerID != o.ProvisionerID || fresh.MTC != nil || fresh.PoP != nil ||
		(fresh.Status != StatusProcessing && fresh.Status != StatusValid && fresh.Status != StatusInvalid) {
		return true, NewErrorISE("classic order observation scope differs")
	}
	*o = *fresh
	if o.Status == StatusInvalid {
		return true, releaseInvalidReplacement(ctx, db, o)
	}
	return true, nil
}
