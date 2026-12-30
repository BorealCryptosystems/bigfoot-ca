//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"testing"

	"github.com/smallstep/nosql"
)

func TestEphemeralClientRevocationRefused(t *testing.T) {
	store, err := nosql.New("memory", "")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner := &DB{DB: store}
	if owner.CanCheckClientRevocation() {
		t.Fatal("ephemeral transactions presented as durable revocation state")
	}
	if _, err := owner.IsClientCertificateRevoked("1"); err == nil {
		t.Fatal("missing ephemeral record accepted as active certificate")
	}
}
