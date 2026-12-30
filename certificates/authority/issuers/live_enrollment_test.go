// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestLiveEnrollmentProviderAdmission(t *testing.T) {
	initial := single(t, ec(t))
	directory, cfg := initial.init(t)
	store, err := registry.Open(directory, cfg)
	must(t, err)
	defer func() { must(t, store.Close()) }()
	seed := initial.request(t, "E1")
	seed.ID = cfg.Site.Attempt
	_, err = PrepareCSR(store, seed, initial.source)
	must(t, err)
	_, err = registry.NewGuard([]*registry.Store{store}, time.Second, 16)
	must(t, err)
	f := single(t, ec(t))
	request := f.request(t, "live")
	ready, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- store.WithProvider(t.Context(), f.source.Reference(), func() error {
			// A real signature holds this resource; no provider double is used.
			_, err := f.source.CreateCSR(request.SubjectDER, request.SPKI)
			close(ready)
			<-release
			return err
		})
	}()
	<-ready
	defer func() {
		close(release)
		must(t, <-result)
	}()
	g := single(t, ec(t))
	next := g.request(t, "independent")
	first, err := PrepareLiveCSR(t.Context(), store, next, g.source)
	must(t, err)
	second, err := PrepareLiveCSR(t.Context(), store, next, g.source)
	must(t, err)
	if string(first) != string(second) {
		t.Fatal("completed request changed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	_, err = PrepareLiveCSR(ctx, store, request, f.source)
	cancel()
	if !errors.Is(err, registry.ErrUncertain) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("provider admission bypassed: %v", err)
	}
	// The reserved request is not repeated after waiting failed.
	if _, err = PrepareLiveCSR(t.Context(), store, request, f.source); !errors.Is(err, registry.ErrUncertain) {
		t.Fatalf("uncertain enrollment repeated: %v", err)
	}
}
