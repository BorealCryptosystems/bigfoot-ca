//go:build go1.27

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestFinalizeCompositeRequest(t *testing.T) {
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	profiles := []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	}
	for index, profile := range profiles {
		t.Run(fmt.Sprintf("%d", profile), func(t *testing.T) {
			key, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "localhost"},
				DNSNames: []string{"localhost"},
			}, key, limits)
			if err != nil {
				t.Fatal(err)
			}
			request := &FinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(csrDER)}
			if err := request.ValidateComposite(profile); err != nil {
				t.Fatalf("valid composite CSR rejected: %v", err)
			}
			if request.csr == nil || request.csr.Subject.CommonName != "localhost" ||
				len(request.csr.DNSNames) != 1 || request.csr.DNSNames[0] != "localhost" {
				t.Fatal("CSR metadata was not preserved")
			}
			if _, err := request.compositeRequest.Composite(); err != nil {
				t.Fatalf("signed DER was not retained: %v", err)
			}
			accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			account := &acme.Account{Key: &jose.JSONWebKey{Key: &accountKey.PublicKey}}
			if err := validateAccountKeySeparation(account, request.csr); err != nil {
				t.Fatalf("distinct account and composite key rejected: %v", err)
			}

			corrupt := append([]byte(nil), csrDER...)
			corrupt[len(corrupt)-1] ^= 1
			assertBadCompositeCSR(t, corrupt, profile)

			other := profiles[(index+1)%len(profiles)]
			assertBadCompositeCSR(t, csrDER, other)
			name, err := profile.Name()
			if err != nil {
				t.Fatal(err)
			}
			allowed := &provisioner.SignaturePolicy{AllowedProfiles: []string{name}}
			mixed := &FinalizeRequest{CSR: request.CSR}
			if err := mixed.validateCompositePolicy(other, allowed); err != nil {
				t.Fatal(err)
			}
			if typed, err := mixed.compositeRequest.Composite(); err != nil || typed.Profile() != profile {
				t.Fatal("ACME issuer profile replaced the subject")
			}
			otherName, err := other.Name()
			if err != nil {
				t.Fatal(err)
			}
			blocked := &FinalizeRequest{CSR: request.CSR}
			if err := blocked.validateCompositePolicy(profile, &provisioner.SignaturePolicy{AllowedProfiles: []string{otherName}}); err == nil || blocked.csr != nil {
				t.Fatal("explicit override did not restrict the default subject")
			}
		})
	}
}

func assertBadCompositeCSR(t *testing.T, der []byte, profile composite.Profile) {
	t.Helper()
	request := &FinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(der)}
	err := request.ValidateComposite(profile)
	var acmeError *acme.Error
	if !errors.As(err, &acmeError) || acmeError.Type != acme.NewError(acme.ErrorBadCSRType, "bad csr").Type {
		t.Fatalf("expected badCSR, got %v", err)
	}
	if request.csr != nil {
		t.Fatal("invalid CSR became usable")
	}
}

func TestFinalizeCompositeRequestMalformed(t *testing.T) {
	request := &FinalizeRequest{CSR: "!!!"}
	if err := request.ValidateComposite(composite.MLDSA44Ed25519); err == nil {
		t.Fatal("invalid base64url was accepted")
	}
}
