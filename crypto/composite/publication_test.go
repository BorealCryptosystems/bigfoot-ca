// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestPublicationGenerationAndDelay(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	const point = "https://issuer.example/crl"
	var old *RevocationTarget
	var oldList []byte
	for i := 0; i < 2; i++ {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		parent := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "same issuer"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, parent, parent, pub, key)
		check(err)
		parent, err = x509.ParseCertificate(der)
		check(err)
		leafKey, _, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "same serial"},
			KeyUsage: x509.KeyUsageDigitalSignature, CRLDistributionPoints: []string{point},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		}
		signed, err := x509.CreateCertificate(rand.Reader, template, parent, leafKey, key)
		check(err)
		target, err := VerifyRevocationTarget([]*x509.Certificate{{Raw: signed}}, []*x509.Certificate{parent}, now)
		check(err)
		list := &x509.RevocationList{Number: big.NewInt(5), ThisUpdate: now.Add(-time.Second), NextUpdate: now.Add(time.Minute)}
		sign := func(uri string) []byte {
			t.Helper()
			names := wrapDER(0xa0, wrapDER(0x86, []byte(uri)))
			list.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: wrapDER(0x30, wrapDER(0xa0, names))}}
			raw, err := x509.CreateRevocationList(rand.Reader, list, parent, key)
			check(err)
			return raw
		}
		delayed := sign(point)
		pending, err := target.CheckPublication(delayed, now, nil)
		check(err)
		if pending.Present || pending.Number != "5" || pending.DistributionPoint != point {
			t.Fatal("incorrect snapshot")
		}
		list.Number = big.NewInt(6)
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: template.SerialNumber, RevocationTime: now.Add(-time.Second)}}
		current := sign(point)
		published, err := target.CheckPublication(current, now, list.Number)
		check(err)
		if !published.Present || published.Number != "6" {
			t.Fatal("missing publication")
		}
		modified := bytes.Clone(current)
		modified[len(modified)-1] ^= 1
		for _, bad := range [][]byte{modified, delayed, sign("https://other.example/crl"), nil} {
			if _, err := target.CheckPublication(bad, now, list.Number); err == nil {
				t.Fatal("accepted missing, invalid or rolled-back CRL")
			}
		}
		if _, err := target.CheckPublication(current, list.NextUpdate, nil); err == nil {
			t.Fatal("accepted stale CRL")
		}
		if i == 1 {
			if _, err := old.CheckPublication(current, now, nil); err == nil {
				t.Fatal("successor CRL accepted for retired leaf")
			}
			if _, err := target.CheckPublication(oldList, now, nil); err == nil {
				t.Fatal("same issuer DN and serial confused generations")
			}
		}
		old, oldList = target, current
	}
}
