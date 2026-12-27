// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestEnrollmentPreservesSignerDiagnostic(t *testing.T) {
	f := single(t, ec(t))
	directory, cfg := f.init(t)
	store, err := registry.Open(directory, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	request := f.request(t, "E1")
	unavailable := f.source
	unavailable.password = password(t)
	csr, err := PrepareCSR(store, request, unavailable)
	if csr != nil || !errors.Is(err, registry.ErrUncertain) || !errors.Is(err, ErrSource) {
		t.Fatalf("lost signer diagnostic or uncertainty: %v", err)
	}
	// Repairing the credentials cannot authorize repeating the reserved call.
	csr, err = PrepareCSR(store, request, f.source)
	if csr != nil || !errors.Is(err, registry.ErrUncertain) {
		t.Fatalf("repeated an uncertain enrollment: %v", err)
	}
}
