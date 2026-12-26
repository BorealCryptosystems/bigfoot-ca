// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestRoutedPermanentIdentifier(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "attested test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, issuer.Public(), issuer)
	check(err)
	root, err := x509.ParseCertificate(rootDER)
	check(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	fixture := func(cn string) (*x509.Certificate, []byte) {
		t.Helper()
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: cn},
		}, key)
		check(err)
		csr, err := x509.ParseCertificateRequest(der)
		check(err)
		data := x509util.NewTemplateData()
		data.SetCommonName(cn)
		data.SetSubjectAlternativeNames(x509util.SubjectAlternativeName{
			Type:  x509util.PermanentIdentifierType,
			Value: "device-123",
		})
		rendered, err := x509util.NewCertificate(csr, x509util.WithTemplate(x509util.DefaultAttestedLeafTemplate, data))
		check(err)
		leaf := rendered.GetCertificate()
		leaf.SerialNumber = big.NewInt(2)
		leaf.NotBefore = now.Add(-time.Minute)
		leaf.NotAfter = now.Add(time.Hour)
		return leaf, csr.RawSubjectPublicKeyInfo
	}
	for _, cn := range []string{"device-123", ""} {
		t.Run("accepted-"+cn, func(t *testing.T) {
			leaf, spki := fixture(cn)
			if _, err := composite.PrepareRoutedLeaf(leaf, rootDER, spki, limits); err == nil {
				t.Fatal("ordinary route accepted an unrepresented identity")
			}
			plan, err := composite.PrepareRoutedAttestedLeaf(leaf, rootDER, spki, "device-123", limits)
			check(err)
			reference, err := x509.CreateCertificate(rand.Reader, leaf, root, leaf.PublicKey, issuer)
			check(err)
			expected, err := x509.ParseCertificate(reference)
			check(err)
			clear(leaf.ExtraExtensions[0].Value)
			leaf.Subject.CommonName = "changed"
			signed, err := plan.Sign(issuer)
			check(err)
			got, err := x509.ParseCertificate(signed)
			check(err)
			check(got.CheckSignatureFrom(root))
			if !bytes.Equal(expected.RawTBSCertificate, got.RawTBSCertificate) ||
				plan.TBSHash() != sha256.Sum256(got.RawTBSCertificate) {
				t.Fatal("immutable certificate differs from independent X.509 encoding")
			}
			sans, err := x509util.ParseSubjectAlternativeNames(got)
			check(err)
			if len(sans.PermanentIdentifiers) != 1 || sans.PermanentIdentifiers[0].Identifier != "device-123" {
				t.Fatal("permanent identifier changed")
			}
			_, err = composite.VerifyMixedChainWithoutRevocation(rootDER, [][]byte{signed}, composite.ChainOptions{
				Time:            now,
				Purpose:         x509.ExtKeyUsageClientAuth,
				DERLimits:       limits,
				MaxCertificates: 3,
				MaxCRLs:         2,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			})
			check(err)
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{"missing", func(c *x509.Certificate) {
			c.ExtraExtensions = nil
		}},
		{"duplicate", func(c *x509.Certificate) { c.ExtraExtensions = append(c.ExtraExtensions, c.ExtraExtensions[0]) }},
		{"other-identity", func(c *x509.Certificate) {
			c.ExtraExtensions[0].Value = bytes.ReplaceAll(c.ExtraExtensions[0].Value, []byte("device-123"), []byte("device-456"))
		}},
		{"other-name-type", func(c *x509.Certificate) {
			c.ExtraExtensions[0].Value = bytes.Replace(c.ExtraExtensions[0].Value, []byte{0x2b, 6, 1, 5, 5, 7, 8, 3}, []byte{0x2b, 6, 1, 5, 5, 7, 8, 4}, 1)
		}},
		{"dns", func(c *x509.Certificate) {
			c.DNSNames = []string{"foreign.test"}
		}},
		{"common-name", func(c *x509.Certificate) {
			c.Subject.CommonName = "foreign"
		}},
		{"unknown-critical", func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: []int{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}})
		}},
		{"malformed", func(c *x509.Certificate) { c.ExtraExtensions[0].Value = []byte{0x30, 0} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, spki := fixture("device-123")
			tc.mutate(leaf)
			if _, err := composite.PrepareRoutedAttestedLeaf(leaf, rootDER, spki, "device-123", limits); err == nil {
				t.Fatal("invalid attested identity accepted")
			}
		})
	}
	leaf, spki := fixture("device-123")
	for _, id := range []string{"", "different", string([]byte{0xff})} {
		if _, err := composite.PrepareRoutedAttestedLeaf(leaf, rootDER, spki, id, limits); err == nil {
			t.Fatal("invalid permanent identifier accepted")
		}
	}
}
