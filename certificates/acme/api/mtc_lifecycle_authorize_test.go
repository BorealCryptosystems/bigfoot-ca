// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"testing"
)

func TestSameMTCLifecycleIdentity(t *testing.T) {
	uri, err := url.Parse("spiffe://example.test/workload")
	if err != nil {
		t.Fatal(err)
	}
	previous := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "example.test"},
		DNSNames:    []string{"example.test", "www.example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		URIs:        []*url.URL{uri},
	}
	csr := &x509.CertificateRequest{
		Subject:     previous.Subject,
		DNSNames:    []string{"www.example.test", "example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		URIs:        []*url.URL{uri},
	}
	if !sameMTCLifecycleIdentity(previous, csr) {
		t.Fatal("identical identity with reordered DNS names was rejected")
	}
	csr.DNSNames = []string{"example.test", "other.example.test"}
	if sameMTCLifecycleIdentity(previous, csr) {
		t.Fatal("changed DNS identity was accepted")
	}
	csr.DNSNames = previous.DNSNames
	csr.IPAddresses = []net.IP{net.ParseIP("127.0.0.2")}
	if sameMTCLifecycleIdentity(previous, csr) {
		t.Fatal("changed IP identity was accepted")
	}
	csr.IPAddresses = previous.IPAddresses
	csr.Subject.CommonName = "other.example.test"
	if sameMTCLifecycleIdentity(previous, csr) {
		t.Fatal("changed subject was accepted")
	}
}
