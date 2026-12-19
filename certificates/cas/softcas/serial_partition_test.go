// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestSoftCASOrdinaryIssuanceRejectsReservedSerialBeforeSigner(t *testing.T) {
	serial := new(big.Int).Lsh(big.NewInt(1), 128)
	newTemplate := func() *x509.Certificate {
		return &x509.Certificate{SerialNumber: new(big.Int).Set(serial)}
	}
	service := new(SoftCAS) // No signer or key manager may be reached.
	for _, test := range []struct {
		name string
		call func() error
	}{
		{"classic issue", func() error {
			_, err := service.CreateCertificate(&apiv1.CreateCertificateRequest{
				Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"classic renewal", func() error {
			_, err := service.RenewCertificate(&apiv1.RenewCertificateRequest{
				Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"CA creation", func() error {
			_, err := service.CreateCertificateAuthority(&apiv1.CreateCertificateAuthorityRequest{
				Type: apiv1.RootCA, Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"composite issue", func() error {
			_, err := service.CreateCompositeCertificate(&apiv1.CreateCompositeCertificateRequest{
				Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"composite renewal", func() error {
			_, err := service.RenewCompositeCertificate(&apiv1.RenewCompositeCertificateRequest{
				Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"SLH issue", func() error {
			_, err := service.CreateSLHCertificate(&apiv1.CreateSLHCertificateRequest{
				Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"SLH renewal", func() error {
			_, err := service.RenewSLHCertificate(&apiv1.RenewSLHCertificateRequest{
				Template: newTemplate(), Lifetime: time.Hour,
			})
			return err
		}},
		{"KEM issue", func() error {
			_, err := service.CreateKEMCertificate(&apiv1.CreateKEMCertificateRequest{
				Template: newTemplate(), Subject: new(mlkem.PublicKey),
				Lifetime: time.Hour,
				Limits:   composite.DERLimits{MaxBytes: 1024, MaxDepth: 1, MaxElements: 1},
			})
			return err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil ||
				!strings.Contains(err.Error(), "reserved for SQL finalization") {
				t.Fatalf("reserved serial reached native signer: %v", err)
			}
		})
	}
}
