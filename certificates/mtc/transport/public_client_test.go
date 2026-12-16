// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestPublicClientPinsPrefixAndRequiresServerTrust(t *testing.T) {
	opts := ClientOptions{
		Timeout: time.Second, MaxRequestBytes: 1,
		MaxResponseBytes: 1024,
	}
	verified := &tls.Config{RootCAs: x509.NewCertPool()}
	client, err := NewPublicClient("https://ca.example.test/c2sp",
		verified, opts)
	if err != nil || client.base != "https://ca.example.test/c2sp" {
		t.Fatalf("public prefix: %v, %v", client, err)
	}
	for _, prefix := range []string{
		"http://ca.example.test/c2sp",
		"https://ca.example.test",
		"https://ca.example.test/c2sp/",
		"https://ca.example.test/c2sp/../private",
		"https://ca.example.test/c2sp?redirect=other",
		"https://other@ca.example.test/c2sp",
	} {
		if _, err := NewPublicClient(prefix, verified, opts); err == nil {
			t.Errorf("accepted invalid public prefix %q", prefix)
		}
	}
	if _, err := NewPublicClient("https://ca.example.test/c2sp",
		&tls.Config{}, opts); err == nil {
		t.Error("accepted implicit server trust")
	}
	if _, err := NewPublicClient("https://ca.example.test/c2sp",
		&tls.Config{RootCAs: x509.NewCertPool(),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			}}, opts); err == nil {
		t.Error("accepted client identity for public distribution")
	}
}
