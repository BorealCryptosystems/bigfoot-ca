// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func unsignedCRLIssuer(t *testing.T, key crypto.Signer, ku x509.KeyUsage) (*x509.Certificate, *x509.RevocationList) {
	t.Helper()
	at := time.Date(2049, 12, 31, 23, 30, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(591),
		Subject:               pkix.Name{CommonName: "test CA", Organization: []string{"Test"}},
		NotBefore:             at.Add(-time.Hour),
		NotAfter:              at.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              ku,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	list := &x509.RevocationList{
		Number:     new(big.Int).Lsh(big.NewInt(1), 158),
		ThisUpdate: at,
		NextUpdate: at.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(2), RevocationTime: at},
			{SerialNumber: big.NewInt(1), RevocationTime: at.Add(-time.Minute), ReasonCode: 1},
		},
	}
	return issuer, list
}

func TestUnsignedIssuerCRLNative(t *testing.T) {
	check := func(key crypto.Signer, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		issuer, list := unsignedCRLIssuer(t, key, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
		for _, n := range []int{2, 0} {
			list.RevokedCertificateEntries = list.RevokedCertificateEntries[:n]
			tbs, err := MarshalUnsignedIssuerCRL(list, issuer.Raw)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := x509.CreateRevocationList(rand.Reader, list, issuer, key)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := x509.ParseRevocationList(raw)
			if err != nil || signed.CheckSignatureFrom(issuer) != nil || !bytes.Equal(tbs, signed.RawTBSRevocationList) {
				t.Fatalf("signature or TBS mismatch with %T for %d entries", key, n)
			}
		}
	}
	check(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	check(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	check(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))
	check(rsa.GenerateKey(rand.Reader, 2048))
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	check(ed, err)
	check(mldsa.GenerateKey(mldsa.MLDSA44()))
	check(mldsa.GenerateKey(mldsa.MLDSA65()))
	check(mldsa.GenerateKey(mldsa.MLDSA87()))
}

func TestUnsignedIssuerCRLRefusals(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, list := unsignedCRLIssuer(t, key, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	noKU, _ := unsignedCRLIssuer(t, key, x509.KeyUsageCertSign)
	reject := func(input *x509.RevocationList, raw []byte) {
		t.Helper()
		if der, err := MarshalUnsignedIssuerCRL(input, raw); err == nil || len(der) != 0 {
			t.Fatal("accepted invalid TBS")
		}
	}
	reject(nil, issuer.Raw)
	reject(list, noKU.Raw)
	noSKID := *issuer
	noSKID.ExtraExtensions = []pkix.Extension{{
		Id:    []int{2, 5, 29, 14},
		Value: []byte{4, 0},
	}}
	raw, err := x509.CreateCertificate(rand.Reader, &noSKID, &noSKID, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	reject(list, raw)
	reject(list, issuer.Raw[:len(issuer.Raw)-1])
	for _, change := range []func(*x509.RevocationList){
		func(l *x509.RevocationList) { l.Number = nil },
		func(l *x509.RevocationList) { l.Number = big.NewInt(0) },
		func(l *x509.RevocationList) { l.SignatureAlgorithm = x509.PureEd25519 },
		func(l *x509.RevocationList) { l.ThisUpdate = issuer.NotBefore.Add(-time.Second) },
		func(l *x509.RevocationList) { l.RevokedCertificateEntries[0].SerialNumber = nil },
		func(l *x509.RevocationList) { l.RevokedCertificateEntries[0].ReasonCode = 7 },
		func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0}}}
		},
		func(l *x509.RevocationList) { l.Number = new(big.Int).Lsh(big.NewInt(1), 159) },
		func(l *x509.RevocationList) { l.NextUpdate = l.ThisUpdate },
		func(l *x509.RevocationList) { l.ThisUpdate = l.ThisUpdate.Add(time.Nanosecond) },
		func(l *x509.RevocationList) { l.RevokedCertificateEntries[0].ReasonCode = 8 },
		func(l *x509.RevocationList) { l.RevokedCertificateEntries[0].RevocationTime = l.NextUpdate },
		func(l *x509.RevocationList) { l.RevokedCertificateEntries[0].SerialNumber = big.NewInt(1) },
		func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 27}, Critical: true}}
		},
		func(l *x509.RevocationList) {
			l.RevokedCertificateEntries = make([]x509.RevocationListEntry, kemLimits().MaxElements/3)
			for i := range l.RevokedCertificateEntries {
				l.RevokedCertificateEntries[i] = x509.RevocationListEntry{
					SerialNumber:   big.NewInt(int64(i + 1)),
					RevocationTime: l.ThisUpdate,
				}
			}
		},
	} {
		candidate := *list
		candidate.RevokedCertificateEntries = append([]x509.RevocationListEntry(nil), list.RevokedCertificateEntries...)
		change(&candidate)
		reject(&candidate, issuer.Raw)
	}
}
