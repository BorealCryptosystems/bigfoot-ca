// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestFixedServiceExpiry(t *testing.T) {
	now := time.Now()
	cert := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}}
	r, err := NewTLSRenewer(cert, func() (*tls.Certificate, error) { t.Error("unexpected renewal"); return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	r.fixedExpiry = true
	r.Run()
	defer r.Stop()
	if r.timer != nil || !r.ValidAt(now) || r.ValidAt(now.Add(time.Hour)) {
		t.Fatal("wrong validity or active timer")
	}
	if err := r.PauseAndWait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !r.Resume() || r.timer != nil {
		t.Fatal("resume scheduled a new signature")
	}
}
