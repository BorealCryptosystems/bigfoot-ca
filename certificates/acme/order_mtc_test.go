// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMTCProcessingOrderKeepsCSRBinding(t *testing.T) {
	csr := &x509.CertificateRequest{Raw: []byte("first CSR")}
	order := &Order{
		ID:        "order",
		Status:    StatusProcessing,
		ExpiresAt: time.Now().Add(time.Hour),
		MTC: &MTCOrderBinding{
			RequestID: sha256.Sum256([]byte("request")),
			CSRHash:   sha256.Sum256(csr.Raw),
		},
	}
	if err := order.Finalize(context.Background(), nil, csr, nil, nil); err == nil {
		t.Fatal("direct signing path accepted a processing MTC order")
	}
	changed := &x509.CertificateRequest{Raw: []byte("different CSR")}
	if err := order.Finalize(context.Background(), nil, changed, nil, nil); err == nil {
		t.Fatal("a different CSR was accepted for a processing order")
	}
	if err := order.UpdateStatus(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(order)
	if err != nil {
		t.Fatal(err)
	}
	var public map[string]any
	if err := json.Unmarshal(encoded, &public); err != nil {
		t.Fatal(err)
	}
	if public["status"] != "processing" || public["certificate"] != nil || public["mtc"] != nil {
		t.Fatalf("incorrect public order: %s", encoded)
	}
	order.MTC = nil
	if err := order.UpdateStatus(context.Background(), nil); err == nil {
		t.Fatal("incomplete processing state was accepted")
	}
}

func TestMTCReservedOrderRefusesDirectFinalization(t *testing.T) {
	csr := &x509.CertificateRequest{Raw: []byte("CSR")}
	order := &Order{
		ID:        "reserved",
		Status:    StatusReady,
		ExpiresAt: time.Now().Add(time.Hour),
		MTC: &MTCOrderBinding{
			RequestID: sha256.Sum256([]byte("request")),
			CSRHash:   sha256.Sum256(csr.Raw),
		},
	}
	if err := order.Finalize(context.Background(), nil, csr, nil, nil); err == nil {
		t.Fatal("reserved order reached the direct signing path")
	}
}

func TestMTCBindingIncludesOrderOwnerAndExactCSR(t *testing.T) {
	order := &Order{
		ID:            "order",
		AccountID:     "account",
		ProvisionerID: "provisioner",
		NotBefore:     time.Unix(1000, 0),
		NotAfter:      time.Unix(5000, 0),
	}
	first, err := order.mtcBinding("origin", []byte("CSR"))
	if err != nil || !first.Valid() || first.Origin != "origin" {
		t.Fatalf("valid binding rejected: %v", err)
	}
	retry, err := order.mtcBinding("origin", []byte("CSR"))
	if err != nil || retry != first {
		t.Fatalf("same request changed binding: %v", err)
	}
	for _, changed := range []struct {
		order  Order
		origin string
		csr    []byte
	}{
		{order: *order, origin: "other origin", csr: []byte("CSR")},
		{order: *order, origin: "origin", csr: []byte("other CSR")},
		{order: Order{ID: "other", AccountID: order.AccountID,
			ProvisionerID: order.ProvisionerID, NotBefore: order.NotBefore,
			NotAfter: order.NotAfter}, origin: "origin", csr: []byte("CSR")},
		{order: Order{ID: order.ID, AccountID: "other",
			ProvisionerID: order.ProvisionerID, NotBefore: order.NotBefore,
			NotAfter: order.NotAfter}, origin: "origin", csr: []byte("CSR")},
	} {
		got, err := changed.order.mtcBinding(changed.origin, changed.csr)
		if err != nil || got.RequestID == first.RequestID {
			t.Fatalf("changed request reused binding: %v", err)
		}
	}
	order.CertificateID = "mtc-" + order.ID
	order.MTC = &first
	if order.MatchesMTCIssuance("origin") {
		t.Fatal("unfinished order accepted")
	}
	order.Status = StatusValid
	if !order.MatchesMTCIssuance("origin") || order.MatchesMTCIssuance("other origin") {
		t.Fatal("completed order was not bound to exactly one log")
	}
	for name, change := range map[string]func(*Order){
		"account":         func(o *Order) { o.AccountID += "x" },
		"provisioner":     func(o *Order) { o.ProvisionerID += "x" },
		"certificate":     func(o *Order) { o.CertificateID += "x" },
		"issued interval": func(o *Order) { o.NotAfter = o.NotAfter.Add(time.Second) },
		"CSR":             func(o *Order) { o.MTC.CSRHash[0] ^= 1 },
		"request":         func(o *Order) { o.MTC.RequestID[0] ^= 1 },
		"origin":          func(o *Order) { o.MTC.Origin = "another origin" },
	} {
		modified := *order
		binding := first
		modified.MTC = &binding
		change(&modified)
		if modified.MatchesMTCIssuance("origin") {
			t.Errorf("changed %s accepted", name)
		}
	}
	if _, err := order.mtcBinding("origin", nil); err == nil {
		t.Fatal("empty CSR received a binding")
	}
	// Single-log records may omit the redundant origin field, but the
	// request hash must still bind the origin and every issuance property.
	legacy := first
	legacy.Origin = ""
	order.MTC = &legacy
	if !order.MatchesMTCIssuance("origin") || order.MatchesMTCIssuance("other origin") {
		t.Fatal("single-log binding was not verified against its original log")
	}
	for name, change := range map[string]func(*Order){
		"account":     func(o *Order) { o.AccountID += "x" },
		"provisioner": func(o *Order) { o.ProvisionerID += "x" },
		"validity":    func(o *Order) { o.NotAfter = o.NotAfter.Add(time.Second) },
		"CSR":         func(o *Order) { o.MTC.CSRHash[0] ^= 1 },
		"request":     func(o *Order) { o.MTC.RequestID[0] ^= 1 },
	} {
		modified := *order
		binding := legacy
		modified.MTC = &binding
		change(&modified)
		if modified.MatchesMTCIssuance("origin") {
			t.Errorf("altered single-log %s accepted", name)
		}
	}
}

func TestMTCSubmissionFailurePreservesDiagnostic(t *testing.T) {
	cause := errors.New("private backend diagnostic")
	for _, action := range []string{"recording", "submitting"} {
		order := &Order{ID: "order"}
		err := order.mtcSubmissionError(context.Background(), nil, cause, action)
		if !errors.Is(err, cause) || !strings.Contains(err.Error(), action) {
			t.Fatalf("lost failure stage or cause: %v", err)
		}
		var problem *Error
		if !errors.As(err, &problem) || strings.Contains(problem.Detail, cause.Error()) {
			t.Fatal("internal diagnostic exposed in the public problem")
		}
	}
}
