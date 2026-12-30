// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"testing"
)

func TestOrderSelectorRequiresAuthenticatedPopulation(t *testing.T) {
	// This SDK view delegates to the real authority but deliberately exposes
	// only the historical method set. It must fail the handler's capability
	// check rather than silently use the provisioner-wide default.
	var legacy interface {
		UsesIssuerRuntime() bool
		AssignACMEOrder(context.Context, string, func(registry.Assignment) error) error
	} = new(authority.Authority)
	wrapped := struct{ interfaceLegacyOrder }{legacy}
	if _, ok := any(wrapped).(orderSelector); ok {
		t.Fatal("incomplete SDK adapter accepted for authenticated population selection")
	}
	if _, ok := any(new(authority.Authority)).(orderSelector); !ok {
		t.Fatal("real authority lacks authenticated population selection")
	}
}

type interfaceLegacyOrder interface {
	UsesIssuerRuntime() bool
	AssignACMEOrder(context.Context, string, func(registry.Assignment) error) error
}
