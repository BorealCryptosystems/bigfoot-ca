// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func c2spPrefixSequence(t *testing.T, urls ...string) []byte {
	t.Helper()
	var content []byte
	for _, url := range urls {
		item, err := asn1.MarshalWithParams(url, "ia5")
		if err != nil {
			t.Fatal(err)
		}
		content = append(content, item...)
	}
	value, err := asn1.Marshal(asn1.RawValue{
		Tag: asn1.TagSequence, IsCompound: true, Bytes: content,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestEncodeC2SPPrefixURLs(t *testing.T) {
	if C2SPPrefixURLObjectID().String() != C2SPPrefixURLOID {
		t.Fatal("C2SP extension OID representations disagree")
	}
	urls := []string{"https://ca.example.test/mtc", "https://ca.example.test/other"}
	encoded, err := EncodeC2SPPrefixURLs(urls)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{
		IsCA: true,
		Extensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2},
			Value: encoded,
		}},
	}
	for _, url := range urls {
		if !HasC2SPPrefixURL(issuer, url) {
			t.Fatalf("encoded prefix %q rejected", url)
		}
	}
	for _, bad := range [][]string{
		nil,
		{"http://ca.example.test/mtc"},
		{"https://ca.example.test/mtc?x=1"},
		{"https://ca.example.test/mtc", "https://ca.example.test/mtc"},
		{string(make([]byte, 2049))},
	} {
		if _, err := EncodeC2SPPrefixURLs(bad); err == nil {
			t.Fatalf("invalid prefix list accepted: %q", bad)
		}
	}
}

func TestC2SPPrefixURLCertificateExtension(t *testing.T) {
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}
	root := "https://ca.example.test"
	path := root + "/mtc"
	issuer := &x509.Certificate{
		IsCA: true,
		Extensions: []pkix.Extension{{
			Id: oid, Value: c2spPrefixSequence(t, root, path),
		}},
	}
	for _, prefix := range []string{root, path} {
		if !HasC2SPPrefixURL(issuer, prefix) {
			t.Fatalf("canonical prefix %q rejected", prefix)
		}
	}
	if HasC2SPPrefixURL(issuer, root+"/other") {
		t.Fatal("unadvertised prefix accepted")
	}

	mutations := []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"non CA", func(c *x509.Certificate) { c.IsCA = false }},
		{"critical", func(c *x509.Certificate) { c.Extensions[0].Critical = true }},
		{"duplicate extension", func(c *x509.Certificate) {
			c.Extensions = append(c.Extensions, c.Extensions[0])
		}},
		{"empty sequence", func(c *x509.Certificate) {
			c.Extensions[0].Value = []byte{0x30, 0}
		}},
		{"trailing DER", func(c *x509.Certificate) {
			c.Extensions[0].Value = append(c.Extensions[0].Value, 0)
		}},
		{"wrong item tag", func(c *x509.Certificate) {
			c.Extensions[0].Value = []byte{0x30, 0x02, 0x0c, 0x00}
		}},
		{"empty item", func(c *x509.Certificate) {
			c.Extensions[0].Value = []byte{0x30, 0x02, 0x16, 0x00}
		}},
		{"non ASCII IA5", func(c *x509.Certificate) {
			c.Extensions[0].Value = []byte{0x30, 0x03, 0x16, 0x01, 0xff}
		}},
		{"HTTP URL", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, "http://ca.example.test/mtc")
		}},
		{"query URL", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, path+"?x=1")
		}},
		{"trailing slash", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, path+"/")
		}},
		{"uppercase host", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, "https://CA.example.test/mtc")
		}},
		{"default port", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, "https://ca.example.test:443/mtc")
		}},
		{"empty port", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, "https://ca.example.test:/mtc")
		}},
		{"trailing dot", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, "https://ca.example.test./mtc")
		}},
		{"later malformed URL", func(c *x509.Certificate) {
			c.Extensions[0].Value = c2spPrefixSequence(t, root, "https://ca.example.test/../mtc")
		}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			candidate := *issuer
			candidate.Extensions = append([]pkix.Extension(nil), issuer.Extensions...)
			mutation.change(&candidate)
			if HasC2SPPrefixURL(&candidate, root) {
				t.Fatal("invalid C2SP prefix extension accepted")
			}
		})
	}
}

func TestCanonicalPublicURLAllowsRootPrefixOnly(t *testing.T) {
	if !canonicalPublicURL("https://ca.example.test", true) ||
		!canonicalPublicURL("https://ca.example.test:8443/mtc", true) ||
		canonicalPublicURL("https://ca.example.test", false) ||
		canonicalPublicURL("https://ca.example.test/", true) {
		t.Fatal("root prefix and resource URL rules diverged")
	}
}
