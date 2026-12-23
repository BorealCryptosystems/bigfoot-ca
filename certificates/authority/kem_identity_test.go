// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"testing"
)

func TestValidateKEMOrderIdentity(t *testing.T) {
	order := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "example.test"},
		DNSNames:    []string{"example.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	tests := []struct {
		name      string
		edit      func(*x509.Certificate)
		wantError bool
	}{
		{"same names", func(*x509.Certificate) {}, false},
		{"other DNS name", func(c *x509.Certificate) {
			c.DNSNames = []string{"other.test"}
		}, true},
		{"extra mailbox", func(c *x509.Certificate) {
			c.EmailAddresses = []string{"unexpected@example.test"}
		}, true},
		{"extra URI", func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "spiffe", Host: "other.test"}}
		}, true},
		{"other common name", func(c *x509.Certificate) {
			c.Subject.CommonName = "other.test"
		}, true},
		{"forged SAN extension", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: kemSANExtension}}
		}, true},
		{"forged key usage extension", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: kemKeyUsageExtension}}
		}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := *order
			test.edit(&candidate)
			err := validateKEMOrderIdentity(order, &candidate)
			if (err != nil) != test.wantError {
				t.Fatalf("error = %v, want error %v", err, test.wantError)
			}
		})
	}
}
