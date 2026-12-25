// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestIssuerParentStatus(t *testing.T) {
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	options := ChainOptions{
		Time: at, Purpose: x509.ExtKeyUsageAny, DERLimits: kemLimits(),
		MaxCertificates: 4, MaxCRLs: 1, MaxNameWork: 10000, MaxPolicyWork: 10000,
	}
	generate := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	r, p, e := generate(), generate(), generate()
	ca := func(serial int64) *x509.Certificate {
		return &x509.Certificate{
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			Subject: pkix.Name{CommonName: big.NewInt(serial).String()}, SerialNumber: big.NewInt(serial),
			NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour),
		}
	}
	issue := func(subject, authority *x509.Certificate, subjectKey, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, subject, authority, &subjectKey.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	for _, tc := range []struct {
		name     string
		limit    int
		dns      string
		usage    x509.KeyUsage
		expected RevocationStatus
	}{
		{"permitted", 2, "ca.allowed.test", x509.KeyUsageCRLSign, RevocationGood},
		{"no-delegation", 1, "ca.allowed.test", x509.KeyUsageCRLSign, RevocationUnknown},
		{"foreign-name", 2, "ca.outside.test", x509.KeyUsageCRLSign, RevocationUnknown},
		{"missing-crl-sign", 2, "ca.allowed.test", 0, RevocationUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := ca(1)
			root.PermittedDNSDomains = []string{"allowed.test"}
			root.PermittedDNSDomainsCritical = true
			root.MaxPathLen = tc.limit
			root = issue(root, root, r, r)
			parent := issue(ca(2), root, p, r)
			sub := ca(3)
			sub.KeyUsage = x509.KeyUsageCertSign | tc.usage
			sub.DNSNames = []string{tc.dns}
			sub.MaxPathLenZero = true
			sub = issue(sub, parent, e, p)
			list := &x509.RevocationList{ThisUpdate: at, NextUpdate: at.Add(time.Minute), Number: big.NewInt(1)}
			raw, err := x509.CreateRevocationList(rand.Reader, list, parent, p)
			if err != nil {
				t.Fatal(err)
			}
			got, err := IssuerParentStatus(root.Raw, [][]byte{parent.Raw, sub.Raw}, raw, options)
			if got != tc.expected || (got == RevocationUnknown) != (err != nil) {
				t.Fatalf("status %v: %v", got, err)
			}
			if got == RevocationGood {
				list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: sub.SerialNumber, RevocationTime: at, ReasonCode: 2}}
				raw, err = x509.CreateRevocationList(rand.Reader, list, parent, p)
				if err != nil {
					t.Fatal(err)
				}
				if status, err := IssuerParentStatus(root.Raw, [][]byte{parent.Raw, sub.Raw}, raw, options); err != nil || status != RevocationRevoked {
					t.Fatalf("lost revocation: %v %v", status, err)
				}
			}
		})
	}
}
