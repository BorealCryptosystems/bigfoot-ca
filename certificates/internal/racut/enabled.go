// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package racut

import (
	"context"
	"sync/atomic"
	"testing"
)

type key struct{}

// A single isolated test child can report boundaries without a request
// context (for example file replacement). No handler exists in normal builds.
var childObserver atomic.Pointer[func(Point)]

func ObserveChild(fn func(Point)) {
	if !testing.Testing() || fn == nil || !childObserver.CompareAndSwap(nil, &fn) {
		panic("invalid test observer")
	}
}

func Mark(point Point) {
	if fn := childObserver.Load(); fn != nil {
		(*fn)(point)
	}
}

func With(ctx context.Context, interrupt func(Point) error) context.Context {
	if !testing.Testing() {
		panic("RA interruption outside test binary")
	}
	return context.WithValue(ctx, key{}, interrupt)
}

func Check(ctx context.Context, point Point) error {
	if interrupt, ok := ctx.Value(key{}).(func(Point) error); ok {
		return interrupt(point)
	}
	return nil
}
