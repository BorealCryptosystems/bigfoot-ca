// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"net/http"
	"runtime"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// slhProofValidationGate bounds concurrent proof and chain verification for
// one authority. Its capacity is captured on first use, not shared globally.
type slhProofValidationGate struct {
	once  sync.Once
	slots chan struct{}
}

func (a *Authority) acquireSLHProofValidation(ctx context.Context) (func(), error) {
	if a == nil {
		return nil, errs.Errorf(http.StatusServiceUnavailable,
			"SLH proof validation is unavailable")
	}
	return a.slhProofValidationGate.acquire(ctx, runtime.GOMAXPROCS(0))
}

func (g *slhProofValidationGate) acquire(ctx context.Context, capacity int) (func(), error) {
	busy := func() error {
		return errs.Errorf(http.StatusServiceUnavailable,
			"SLH proof validation is unavailable")
	}
	if g == nil || ctx == nil || ctx.Err() != nil {
		return nil, busy()
	}
	g.once.Do(func() {
		if capacity < 1 {
			capacity = 1
		}
		g.slots = make(chan struct{}, capacity)
	})
	select {
	case g.slots <- struct{}{}:
		if ctx.Err() != nil {
			<-g.slots
			return nil, busy()
		}
		var once sync.Once
		return func() {
			once.Do(func() { <-g.slots })
		}, nil
	default:
		return nil, busy()
	}
}
