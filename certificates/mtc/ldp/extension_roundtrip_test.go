// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"slices"
	"testing"
)

func TestExperimentalLDPExtensionPreservesApprovedURIs(t *testing.T) {
	const oid = "1.3.6.1.4.1.68084.1.2.2.1.1"
	uris := []string{
		"https://ldp.example.test/1/ldp",
		"https://backup.example.test/mtc%2Dproof/",
	}
	extension, err := BuildExtension(oid, uris, 8, 512)
	if err != nil || extension.Critical {
		t.Fatalf("build noncritical LDP extension: %v", err)
	}
	certificate := &x509.Certificate{Extensions: []pkix.Extension{extension}}
	if extension.Id.String() != oid {
		t.Fatalf("unexpected LDP extension identifier: %s", extension.Id)
	}
	const bigfootRoot = "1.3.6.1.4.1.68084.1.2"
	if _, err := ParseExtension(certificate, bigfootRoot, 8, 512); err == nil {
		t.Fatal("accepted the Bigfoot namespace as an alias for the LDP extension")
	}
	got, err := ParseExtension(certificate, oid, 8, 512)
	if err != nil || !slices.Equal(got, uris) {
		t.Fatalf("LDP URI round trip = %v, %v", got, err)
	}
	for name, mutate := range map[string]func(*x509.Certificate){
		"critical": func(cert *x509.Certificate) {
			cert.Extensions[0].Critical = true
		},
		"duplicate": func(cert *x509.Certificate) {
			cert.Extensions = append(cert.Extensions, extension)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := &x509.Certificate{Extensions: []pkix.Extension{extension}}
			mutate(candidate)
			if _, err := ParseExtension(candidate, oid, 8, 512); err == nil {
				t.Fatal("invalid LDP extension was accepted")
			}
		})
	}
	if _, err := BuildExtension(oid,
		[]string{"https://ldp.example.test/a/%2E%2E/b"}, 8, 512); err == nil {
		t.Fatal("traversal in LDP URI was accepted")
	}
	if _, err := BuildExtension(oid, uris, 8, 32); err == nil {
		t.Fatal("oversized LDP extension was accepted")
	}
}
