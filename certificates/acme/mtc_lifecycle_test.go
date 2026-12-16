// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import "testing"

func TestMTCLifecycleBindingCanonicalIdentity(t *testing.T) {
	binding := MTCLifecycleBinding{
		Version: 1, Operation: "renew",
		CAIdentity:     "oid/1.3.6.1.4.1.32473.1",
		PreviousOrigin: "oid/1.3.6.1.4.1.32473.1.0.1",
		PreviousIndex:  0,
		CSRHash:        [32]byte{1},
	}
	if !binding.Valid() {
		t.Fatal("valid canonical issuance identity refused")
	}
	foreign := binding
	foreign.PreviousOrigin = "oid/1.3.6.1.4.1.32473.2.0.1"
	if foreign.Valid() {
		t.Fatal("foreign CA origin accepted")
	}
	outside := binding
	outside.PreviousIndex = 1 << 48
	if outside.Valid() {
		t.Fatal("out-of-range MTC log index accepted")
	}
}

func TestOrderMatchesMTCLifecycleIntent(t *testing.T) {
	binding := MTCLifecycleBinding{
		Version: 1, Operation: "renew",
		CAIdentity:     "oid/1.3.6.1.4.1.32473.1",
		PreviousOrigin: "oid/1.3.6.1.4.1.32473.1.0.1",
		CSRHash:        [32]byte{1},
	}
	intent := &mtcLifecycleIntent{binding: binding}
	ready := &Order{Status: StatusReady}
	if !ready.matchesMTCLifecycle(intent) ||
		!ready.matchesMTCLifecycle(nil) {
		t.Fatal("new ready order intent rejected")
	}
	ready.MTC = &MTCOrderBinding{RequestID: [32]byte{1},
		CSRHash: binding.CSRHash}
	if ready.matchesMTCLifecycle(intent) {
		t.Fatal("ordinary MTC reservation upgraded to lifecycle")
	}
	ready.MTCLifecycle = &binding
	if !ready.matchesMTCLifecycle(intent) ||
		ready.matchesMTCLifecycle(nil) {
		t.Fatal("proved reservation was not bound to its intent")
	}
	changed := *intent
	changed.binding.Operation = "rekey"
	if ready.matchesMTCLifecycle(&changed) {
		t.Fatal("different lifecycle operation accepted")
	}
	for _, status := range []Status{StatusProcessing, StatusValid} {
		ready.Status = status
		if !ready.matchesMTCLifecycle(intent) {
			t.Fatalf("same durable intent refused in %s", status)
		}
		ready.MTCLifecycle = nil
		if ready.matchesMTCLifecycle(intent) {
			t.Fatalf("new lifecycle proof upgraded ordinary %s order", status)
		}
		ready.MTCLifecycle = &binding
	}
}
