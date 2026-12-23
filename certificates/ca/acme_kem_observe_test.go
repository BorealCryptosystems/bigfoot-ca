// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"testing"
)

func TestKEMOrderCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewKEMOrderReader(ctx, "", "", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("reader construction ignored cancellation")
	}
	if order, chain, err := new(KEMOrderReader).Observe(ctx, ""); !errors.Is(err, context.Canceled) || order != nil || chain != nil {
		t.Fatal("canceled observation returned data or lost the cancellation")
	}
}

func TestKEMOrderReference(t *testing.T) {
	const base = "https://ca.example/acme/kem"
	const dir = base + "/directory"
	if ValidateKEMOrderURL(dir, base+"/order/AbC-123_4") != nil {
		t.Fatal("valid order refused")
	}
	for _, ref := range []string{
		"https://other.example/acme/kem/order/1", "https://ca.example/acme/other/order/1",
		"https://user@ca.example/acme/kem/order/1", base + "/order/../1", base + "/order/a%2fb", base + "/order/1/finalize",
		base + "/order/1?x", base + "/order/1#x", base + "/order/", base + "/certificate/1", base + "/order/.", base + "/order/1/",
	} {
		if ValidateKEMOrderURL(dir, ref) == nil {
			t.Fatal("invalid resource allowed")
		}
	}
}
