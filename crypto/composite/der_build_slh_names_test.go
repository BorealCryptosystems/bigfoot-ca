// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type slhNameCountingSigner struct {
	crypto.Signer
	calls int
}

func (signer *slhNameCountingSigner) Sign(random io.Reader, digest []byte,
	options crypto.SignerOpts,
) ([]byte, error) {
	signer.calls++
	return signer.Signer.Sign(random, digest, options)
}

func TestValidateSLHCertificateNames(t *testing.T) {
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	for _, tc := range []struct {
		name     string
		template *x509.Certificate
		wantErr  bool
	}{
		{
			name: "valid DNS",
			template: &x509.Certificate{
				Subject:  pkix.Name{CommonName: "valid.example.invalid"},
				DNSNames: []string{"valid.example.invalid"},
			},
		},
		{
			name: "invalid DNS underscore",
			template: &x509.Certificate{
				Subject:  pkix.Name{CommonName: "_bad.example.invalid"},
				DNSNames: []string{"_bad.example.invalid"},
			},
			wantErr: true,
		},
		{
			name: "invalid DNS leading hyphen",
			template: &x509.Certificate{
				Subject:  pkix.Name{CommonName: "-bad.example.invalid"},
				DNSNames: []string{"-bad.example.invalid"},
			},
			wantErr: true,
		},
		{
			name: "invalid overridden SAN",
			template: &x509.Certificate{
				Subject:  pkix.Name{CommonName: "valid.example.invalid"},
				DNSNames: []string{"valid.example.invalid"},
				ExtraExtensions: []pkix.Extension{{
					Id: asn1.ObjectIdentifier{2, 5, 29, 17},
					Value: []byte{0x30, 0x16, 0x82, 0x14,
						'_', 'b', 'a', 'd', '.', 'e', 'x', 'a', 'm', 'p',
						'l', 'e', '.', 'i', 'n', 'v', 'a', 'l', 'i', 'd'},
				}},
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSLHCertificateNames(tc.template, limits)
			if (err != nil) != tc.wantErr {
				t.Fatalf("name validation error=%v, want error=%t", err, tc.wantErr)
			}
		})
	}
}

func TestCreateSLHCertificateRejectsInvalidNamesBeforeSigning(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	signer := &slhNameCountingSigner{Signer: key}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "_bad.example.invalid"},
		DNSNames:              []string{"_bad.example.invalid"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	if _, err := CreateSLHCertificateFromIssuer(template, nil,
		key.PublicKey(), signer, limits); err == nil {
		t.Fatal("unverifiable DNS name was signed")
	}
	if signer.calls != 0 {
		t.Fatal("issuer signer was called for an unverifiable DNS name")
	}
}
