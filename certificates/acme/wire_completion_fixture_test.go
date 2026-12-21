// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"errors"
)

// wireCompletionFixture observes the single completion call made after Wire
// token validation. It does not emulate the store's transactional behavior.
type wireCompletionFixture struct {
	*MockWireDB
	complete func(context.Context, *Challenge, string, string, map[string]any) error
}

var _ WireChallengeCompleter = (*wireCompletionFixture)(nil)
var _ WireDB = (*wireCompletionFixture)(nil)

func (f *wireCompletionFixture) CompleteWireChallenge(ctx context.Context,
	challenge *Challenge, provisionerID, orderID string, claims map[string]any,
) error {
	if f.complete == nil {
		return errors.New("Wire completion fixture has no assertion")
	}
	return f.complete(ctx, challenge, provisionerID, orderID, claims)
}
