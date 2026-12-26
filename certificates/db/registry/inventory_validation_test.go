// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestInventoryObservationFieldDiagnostics(t *testing.T) {
	_, _, original, retiring, _ := inventoryReportFixture(t, Bolt)
	original.Clients = original.Clients[1:]
	raw, err := json.Marshal(original)
	must(t, err)
	for _, tc := range []struct {
		code                string
		client, observation int
		change              func(*InventoryObservations)
	}{
		{"schema", 0, 0, func(o *InventoryObservations) { o.Schema = 2 }},
		{"authority-syntax", 0, 0, func(o *InventoryObservations) { o.Authority = "private-marker" }},
		{"client-limit", 0, 0, func(o *InventoryObservations) { o.Clients = make([]ObservedClient, 4097) }},
		{"time", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].ObservedAt = "private-marker" }},
		{"use", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].Use = "private marker" }},
		{"digest", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].EvidenceSHA256 = "private-marker" }},
		{"chain", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].Certificate.ChainSHA256 = nil }},
		{"tls", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].TLS = nil }},
		{"issuance", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].Certificate.Issuance = "private-marker" }},
		{"purpose", 1, 1, func(o *InventoryObservations) { o.Clients[0].Observations[0].Purpose = "private-marker" }},
		{"observation-limit", 1, 16385, func(o *InventoryObservations) {
			first := o.Clients[0].Observations[0]
			o.Clients[0].Observations = make([]PathObservation, 16385)
			for i := range o.Clients[0].Observations {
				o.Clients[0].Observations[i] = first
			}
		}},
	} {
		t.Run(tc.code, func(t *testing.T) {
			var changed InventoryObservations
			must(t, json.Unmarshal(raw, &changed))
			tc.change(&changed)
			err := changed.validate()
			var diagnostic *InventoryObservationError
			if !errors.As(err, &diagnostic) || !errors.Is(err, ErrInvalid) ||
				diagnostic.Code != tc.code || diagnostic.Client != tc.client || diagnostic.Observation != tc.observation ||
				strings.Contains(err.Error(), "private") {
				t.Fatal("incorrect or disclosing diagnostic", err)
			}
		})
	}
	for _, tc := range []struct {
		code string
		keys []Digest
	}{
		{"retirement-key-invalid", []Digest{{}}},
		{"retirement-key-invalid", []Digest{retiring, retiring}},
		{"retirement-key-limit", make([]Digest, 257)},
	} {
		err := inventoryReportInput(original, tc.keys, clock())
		var diagnostic *InventoryObservationError
		if !errors.As(err, &diagnostic) || diagnostic.Code != tc.code ||
			diagnostic.Client != 0 || diagnostic.Observation != 0 || !errors.Is(err, ErrInvalid) {
			t.Fatal("retirement validation lost its code", err)
		}
	}
}

func TestInventoryCRLFieldDiagnostics(t *testing.T) {
	o := PathObservation{Use: "service", Purpose: "crl", ObservedAt: clock().Format(time.RFC3339),
		EvidenceSHA256: inventoryHex(digest("trace")),
		CRL: &CRLObservation{
			ScopeSHA256: inventoryHex(digest("scope")), DERSHA256: inventoryHex(digest("list")),
			AnchorKeySHA256: inventoryHex(digest("anchor")),
			ChainSHA256:     []string{inventoryHex(digest("issuer"))},
		},
	}
	if code := o.validationCode(); code != "" {
		t.Fatal(code)
	}
	o.CRL.DERSHA256 = "private-marker"
	if code := o.validationCode(); code != "digest" {
		t.Fatal("wrong CRL digest diagnostic", code)
	}
	o.CRL.DERSHA256 = inventoryHex(digest("list"))
	o.CRL.ChainSHA256 = nil
	if code := o.validationCode(); code != "chain" {
		t.Fatal("wrong CRL chain diagnostic", code)
	}
}

func TestInventoryRetirementKeyParser(t *testing.T) {
	key := digest("known format")
	keys, err := ParseInventoryRetirementKeys([]string{inventoryHex(key)})
	must(t, err)
	if len(keys) != 1 || keys[0] != key {
		t.Fatal("key changed")
	}
	for _, tc := range []struct {
		values []string
		code   string
	}{
		{[]string{"private-marker"}, "retirement-key-invalid"},
		{[]string{strings.Repeat("0", 64)}, "retirement-key-invalid"},
		{[]string{strings.ToUpper(inventoryHex(key))}, "retirement-key-invalid"},
		{[]string{inventoryHex(key), inventoryHex(key)}, "retirement-key-invalid"},
		{make([]string, 257), "retirement-key-limit"},
	} {
		keys, err := ParseInventoryRetirementKeys(tc.values)
		var diagnostic *InventoryObservationError
		if keys != nil || !errors.As(err, &diagnostic) || diagnostic.Code != tc.code ||
			!errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "private") {
			t.Fatal("key parser lost structured refusal", err)
		}
	}
}
