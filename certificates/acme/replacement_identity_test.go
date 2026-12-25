// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func TestReplacementIdentities(t *testing.T) {
	a := Identifier{Type: DNS, Value: "a.example"}
	b := Identifier{Type: DNS, Value: "b.example"}
	c := Identifier{Type: DNS, Value: "c.example"}
	alias := Identifier{Type: DNS, Value: "A.EXAMPLE."}
	ip := Identifier{Type: IP, Value: "::ffff:192.0.2.3"}
	pop := Identifier{Type: PoP}
	prior := &Order{Identifiers: []Identifier{a, b, pop}}
	leaf := &x509.Certificate{DNSNames: []string{b.Value, a.Value}}
	for _, tc := range []struct {
		name string
		ids  []Identifier
		want decision.Link
	}{
		{"reordered", []Identifier{b, alias}, decision.Exact},
		{"added", []Identifier{a, b, c}, decision.Overlap},
		{"removed", []Identifier{a}, decision.Overlap},
		{"changed", []Identifier{a, c}, decision.Overlap},
		{"disjoint", []Identifier{c}, 0},
		{"marker only in common", []Identifier{c, pop}, 0},
		{"duplicate marker", []Identifier{a, b, pop, pop}, 0},
		{"duplicate DNS", []Identifier{a, b, alias}, 0},
		{"duplicate IP", []Identifier{b, ip, {Type: IP, Value: "192.0.2.3"}}, 0},
		{"wildcard", []Identifier{{Type: DNS, Value: "*.a.example"}}, 0},
		{"unknown", []Identifier{a, {Type: "other", Value: "b.example"}}, 0},
		{"zone", []Identifier{a, {Type: IP, Value: "fe80::1%local"}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, allow := range []bool{false, true} {
				got, ok := ReplacementLink(prior, leaf, tc.ids, allow)
				want := tc.want
				if !allow && want == decision.Overlap {
					want = 0
				}
				if ok != (want != 0) || got != want {
					t.Fatalf("allowOverlap=%v: link %d, accepted %v, want %d", allow, got, ok, want)
				}
			}
		})
	}
	for _, names := range [][]string{{a.Value}, {a.Value, b.Value, c.Value}, {a.Value, b.Value, a.Value}} {
		if _, ok := ReplacementLink(prior, &x509.Certificate{DNSNames: names}, []Identifier{a}, true); ok {
			t.Fatal("partial or ambiguous prior leaf accepted")
		}
	}
	prior.Identifiers = []Identifier{ip}
	leaf = &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("192.0.2.3")}}
	if link, ok := ReplacementLink(prior, leaf, []Identifier{{Type: IP, Value: "192.0.2.3"}}, false); !ok || link != decision.Exact {
		t.Fatal("canonical IP equality lost")
	}
}

func TestReplacementProof(t *testing.T) {
	o := Order{Identifiers: []Identifier{{Type: DNS, Value: "a.example."}, {Type: IP, Value: "192.0.2.1"}}}
	for _, tc := range []struct {
		name   string
		change func(*x509.CertificateRequest)
	}{
		{"canonical", nil},
		{"different", func(c *x509.CertificateRequest) { c.DNSNames[0] = "b.example" }},
		{"duplicate", func(c *x509.CertificateRequest) { c.DNSNames = append(c.DNSNames, "a.example.") }},
		{"missing", func(c *x509.CertificateRequest) { c.IPAddresses = nil }},
		{"extra", func(c *x509.CertificateRequest) { c.DNSNames = append(c.DNSNames, "b.example") }},
		{"wildcard", func(c *x509.CertificateRequest) { c.DNSNames[0] = "*.a.example" }},
		{"foreign CN", func(c *x509.CertificateRequest) { c.Subject.CommonName = "b.example" }},
		{"email", func(c *x509.CertificateRequest) { c.EmailAddresses = []string{"a@example.org"} }},
		{"unknown SAN", func(c *x509.CertificateRequest) {
			c.Extensions = []pkix.Extension{{Id: []int{2, 5, 29, 17}, Value: []byte{0x30, 3, 0x88, 1, 42}}}
		}},
		{"malformed", func(c *x509.CertificateRequest) {
			c.Extensions = []pkix.Extension{{Id: []int{2, 5, 29, 17}, Value: []byte{0x30}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csr := &x509.CertificateRequest{DNSNames: []string{"A.EXAMPLE"}, IPAddresses: []net.IP{net.ParseIP("::ffff:192.0.2.1")}}
			if tc.change != nil {
				tc.change(csr)
			}
			err := o.verifyOrderSubject(csr)
			if (err == nil) != (tc.change == nil) {
				t.Fatalf("unexpected proof decision: %v", err)
			}
		})
	}
}
