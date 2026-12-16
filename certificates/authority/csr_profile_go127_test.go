//go:build go1.27

package authority

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func TestValidateMLDSACSRProfile(t *testing.T) {
	for _, tc := range []struct {
		profile string
		params  mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509util.CreateCertificateRequest("leaf.example", []string{"leaf.example"}, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatal(err)
			}
			if err := validateCSRProfile(tc.profile, csr); err != nil {
				t.Fatal(err)
			}
			if err := validateCSRProfile("classic", csr); err != nil {
				t.Fatalf("classic CSR behavior changed: %v", err)
			}
			wrongProfile := "ML-DSA-44"
			if tc.profile == wrongProfile {
				wrongProfile = "ML-DSA-65"
			}
			err = validateCSRProfile(wrongProfile, csr)
			var capabilityErr *capability.Error
			if !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.InvalidProfileCode {
				t.Fatalf("wrong parameter set refusal = %v", err)
			}
		})
	}
	classicKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicCSR, err := x509util.CreateCertificateRequest("leaf.example", []string{"leaf.example"}, classicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCSRProfile("ML-DSA-44", classicCSR); err == nil {
		t.Fatal("classical CSR accepted by ML-DSA profile")
	}
	if err := validateCSRProfile("ML-DSA-44", nil); err == nil {
		t.Fatal("absent CSR accepted")
	}
	if err := validateCSRProfile("ML-DSA-00", classicCSR); err == nil {
		t.Fatal("unknown profile accepted")
	}
}
