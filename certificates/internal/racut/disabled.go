// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !bigfoot_ra_faults

package racut

import "context"

func Check(context.Context, Point) error { return nil }

func Mark(Point) {}
