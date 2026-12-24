// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
)

func TestMTCSQLIssuerCoordinationFailsClosed(t *testing.T) {
	local := &Issuer{}
	if _, err := local.WithFencedWorker(&worker.Worker{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("local issuer accepted SQL coordination: %v", err)
	}
	// An uninitialized worker must refuse the operation before the issuer
	// can reach either storage or a signer, even when no effect is pending.
	broken := &Issuer{
		coordinator:    &worker.Worker{},
		authorityKeyID: []byte{1},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	id := [32]byte{1}
	template := &x509.Certificate{}
	if _, err := broken.SubmitContext(ctx, id, template, []byte{1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled submit: %v", err)
	}
	if _, err := broken.SubmitContext(t.Context(), id, template, []byte{1}); !errors.Is(err, worker.ErrDivergent) {
		t.Fatalf("submit without a fenced coordinator: %v", err)
	}
	if _, err := broken.Complete(t.Context(), id, time.Now()); !errors.Is(err, worker.ErrDivergent) {
		t.Fatalf("complete without a fenced coordinator: %v", err)
	}
}
