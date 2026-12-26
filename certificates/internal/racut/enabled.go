// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package racut

import (
	"context"
	"testing"
)

type key struct{}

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
