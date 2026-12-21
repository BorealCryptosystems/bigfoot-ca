// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestCreateWireSubjectRequiresUserAndDevice(t *testing.T) {
	user := Identifier{
		Type:  WireUser,
		Value: `{"name":"Alice Smith","domain":"wire.com","handle":"wireapp://%40alice_wire@wire.com"}`,
	}
	device := Identifier{
		Type:  WireDevice,
		Value: `{"name":"device","domain":"wire.com","client-id":"wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@wire.com","handle":"wireapp://%40alice_wire@wire.com"}`,
	}
	csr := &x509.CertificateRequest{Subject: pkix.Name{
		Organization: []string{"wire.com"},
		Names: []pkix.AttributeTypeAndValue{{
			Type:  asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 3, 1, 241},
			Value: "Alice Smith",
		}},
	}}
	for _, scenario := range []struct {
		name        string
		identifiers []Identifier
		wantValid   bool
	}{
		{name: "user only", identifiers: []Identifier{user}},
		{name: "device only", identifiers: []Identifier{device}},
		{name: "duplicate user", identifiers: []Identifier{user, user, device}},
		{name: "duplicate device", identifiers: []Identifier{user, device, device}},
		{name: "foreign identifier", identifiers: []Identifier{user, device, {Type: DNS, Value: "wire.com"}}},
		{name: "user and device", identifiers: []Identifier{user, device}, wantValid: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			subject, err := createWireSubject(&Order{Identifiers: scenario.identifiers}, csr)
			if !scenario.wantValid {
				if err == nil || !strings.Contains(err.Error(),
					"order must have exactly one WireUser and WireDevice identifier") {
					t.Fatalf("invalid Wire identifiers accepted: %v", err)
				}
				return
			}
			if err != nil || subject.CommonName != "Alice Smith" ||
				len(subject.Organization) != 1 || subject.Organization[0] != "wire.com" {
				t.Fatalf("valid Wire pair rejected or changed: subject=%+v error=%v", subject, err)
			}
		})
	}
}
