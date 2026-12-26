// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestFinalizeSLHRequestProfiles(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			der := slhACMECSR(t, profile)
			request := &FinalizeRequest{
				CSR: base64.RawURLEncoding.EncodeToString(der),
			}
			if err := request.ValidateSLH(profile.String()); err != nil {
				t.Fatalf("valid CSR rejected: %v", err)
			}
			if request.csr == nil || request.csr.Subject.CommonName != "slh.example.invalid" ||
				len(request.csr.DNSNames) != 1 || request.csr.DNSNames[0] != "slh.example.invalid" {
				t.Fatal("signed name was not projected for ACME authorization")
			}
			stored := request.signatureRequest.RawDER()
			if !bytes.Equal(stored, der) {
				t.Fatal("signed CSR bytes were not retained")
			}
			stored[0] ^= 1
			if _, err := request.signatureRequest.SLH(); err != nil {
				t.Fatalf("caller mutated retained CSR: %v", err)
			}
		})
	}
}

func TestFinalizeSLHRequestRefusals(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	der := slhACMECSR(t, profile)
	other := slhdsa.Profiles()[1]
	t.Run("issuer profile", func(t *testing.T) {
		assertBadSLHCSR(t, der, other.String())
	})
	t.Run("altered signature", func(t *testing.T) {
		altered := append([]byte(nil), der...)
		altered[len(altered)-1] ^= 1
		assertBadSLHCSR(t, altered, profile.String())
	})
	t.Run("truncated DER", func(t *testing.T) {
		assertBadSLHCSR(t, der[:len(der)-1], profile.String())
	})
	t.Run("classic CSR", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		classic, err := x509.CreateCertificateRequest(rand.Reader,
			&x509.CertificateRequest{DNSNames: []string{"slh.example.invalid"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		assertBadSLHCSR(t, classic, profile.String())
	})
	t.Run("encoded size", func(t *testing.T) {
		oversized := make([]byte, maxACMESLHCSRBytes+1)
		assertBadSLHCSR(t, oversized, profile.String())
	})
	t.Run("malformed base64", func(t *testing.T) {
		request := &FinalizeRequest{CSR: "!!!"}
		assertSLHError(t, request.ValidateSLH(profile.String()), acme.ErrorMalformedType)
		if request.csr != nil || len(request.signatureRequest.RawDER()) != 0 {
			t.Fatal("malformed CSR became usable")
		}
	})
	t.Run("invalid retry clears prior projection", func(t *testing.T) {
		request := &FinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(der)}
		if err := request.ValidateSLH(profile.String()); err != nil {
			t.Fatal(err)
		}
		request.CSR = "!!!"
		assertSLHError(t, request.ValidateSLH(profile.String()), acme.ErrorMalformedType)
		if request.csr != nil || len(request.signatureRequest.RawDER()) != 0 {
			t.Fatal("previous CSR remained usable after invalid retry")
		}
	})
}

func slhACMECSR(t *testing.T, profile slhdsa.Profile) []byte {
	t.Helper()
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "slh.example.invalid"},
		DNSNames: []string{"slh.example.invalid"},
	}, key, acmeSLHCSRLimits)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func assertBadSLHCSR(t *testing.T, der []byte, profile string) {
	t.Helper()
	request := &FinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(der)}
	assertSLHError(t, request.ValidateSLH(profile), acme.ErrorBadCSRType)
	if request.csr != nil || len(request.signatureRequest.RawDER()) != 0 {
		t.Fatal("rejected CSR became usable")
	}
}

func assertSLHError(t *testing.T, err error, typ acme.ProblemType) {
	t.Helper()
	var acmeError *acme.Error
	if !errors.As(err, &acmeError) || acmeError.Type != acme.NewError(typ, "invalid").Type {
		t.Fatalf("error = %v, want ACME %s", err, typ)
	}
}
