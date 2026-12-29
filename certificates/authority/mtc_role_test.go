// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestValidateMTCRoleAuthority(t *testing.T) {
	configured := func() *Authority {
		return &Authority{
			mtcRole: true,
			config: &config.Config{
				MTC: &config.MTCConfig{ProvisionerID: "acme/mtc-test"},
				AuthorityConfig: &config.AuthConfig{
					Provisioners: provisioner.List{
						&provisioner.ACME{Name: "mtc-test", Type: "ACME"},
					},
				},
			},
		}
	}
	if err := configured().validateMTCRole(); err != nil {
		t.Fatalf("valid MTC authority rejected: %v", err)
	}
	checks := map[string]func(*Authority){
		"X.509 runtime": func(a *Authority) {
			a.issuerRuntime = &IssuerRuntime{}
		},
		"X.509 issuer plan": func(a *Authority) {
			a.config.Issuers = []byte(`[]`)
		},
		"admin API": func(a *Authority) {
			a.config.AuthorityConfig.EnableAdmin = true
		},
		"extra provisioner": func(a *Authority) {
			a.config.AuthorityConfig.Provisioners = append(
				a.config.AuthorityConfig.Provisioners,
				&provisioner.ACME{Name: "other", Type: "ACME"},
			)
		},
		"wrong identity": func(a *Authority) {
			a.config.MTC.ProvisionerID = "acme/other"
		},
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			a := configured()
			change(a)
			if err := a.validateMTCRole(); err == nil {
				t.Fatal("incompatible MTC authority accepted")
			}
		})
	}
}

func TestMTCRoleRefusesClassicRevocationAndCRL(t *testing.T) {
	called := false
	a := &Authority{
		mtcRole: true,
		config: &config.Config{
			CRL: &config.CRLConfig{Enabled: true},
		},
		db: &db.MockAuthDB{
			MRevoke: func(*db.RevokedCertificateInfo) error {
				called = true
				return nil
			},
		},
	}
	if err := a.Revoke(context.Background(), nil); err == nil {
		t.Fatal("MTC role accepted classical revocation")
	}
	if err := a.GenerateCertificateRevocationList(); err == nil {
		t.Fatal("MTC role accepted classical CRL generation")
	}
	if called {
		t.Fatal("classical MTC request reached revocation storage")
	}
}

func TestMTCRoleRefusesClassicIssuance(t *testing.T) {
	a := &Authority{mtcRole: true}
	if _, err := a.SignWithContext(context.Background(), nil,
		provisioner.SignOptions{}); err == nil {
		t.Fatal("MTC role accepted classical signing")
	}
	if _, err := a.RenewContext(context.Background(), nil, nil); err == nil {
		t.Fatal("MTC role accepted classical renewal")
	}
	checks := map[string]func() error{
		"composite sign": func() error {
			_, err := a.SignCompositeWithContext(context.Background(),
				casapi.X509Request{}, provisioner.SignOptions{})
			return err
		},
		"composite renew": func() error {
			_, err := a.RenewCompositeWithToken(context.Background(), "", nil)
			return err
		},
		"SLH sign": func() error {
			_, err := a.SignSLHWithContext(context.Background(),
				casapi.X509Request{}, provisioner.SignOptions{})
			return err
		},
		"ML-KEM sign": func() error {
			_, err := a.SignKEMWithContext(context.Background(), nil, nil,
				provisioner.SignOptions{}, nil, nil)
			return err
		},
		"SSH sign": func() error {
			_, err := a.SignSSH(context.Background(), nil,
				provisioner.SignSSHOptions{})
			return err
		},
	}
	for name, call := range checks {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil {
				t.Fatal("MTC role accepted a classical mutation")
			}
		})
	}
}

func TestMTCRoleRevocationDoesNotCallClassicCAS(t *testing.T) {
	stored := false
	a := &Authority{
		mtcRole:      true,
		config:       &config.Config{},
		provisioners: provisioner.NewCollection(provisioner.Audiences{}),
		db: &db.MockAuthDB{
			MRevoke: func(*db.RevokedCertificateInfo) error {
				stored = true
				return nil
			},
		},
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(12),
		Raw:          []byte{1, 2, 3},
	}
	if err := a.revokeWithCRL(context.Background(), &RevokeOptions{
		Serial: "12",
		Crt:    cert,
		ACME:   true,
	}, func() error {
		t.Fatal("disabled CRL writer was called")
		return nil
	}); err != nil {
		t.Fatalf("MTC revocation reached the absent classical CAS: %v", err)
	}
	if !stored {
		t.Fatal("MTC revocation was not persisted")
	}
}

func TestMTCRoleRefusesExpiredCRL(t *testing.T) {
	a := &Authority{
		mtcRole: true,
		config:  &config.Config{CRL: &config.CRLConfig{Enabled: true}},
		db: &db.MockAuthDB{
			MGetCRL: func() (*db.CertificateRevocationListInfo, error) {
				return &db.CertificateRevocationListInfo{
					Number:    1,
					ExpiresAt: time.Now().Add(-time.Minute),
					DER:       []byte{1},
				}, nil
			},
		},
	}
	if _, err := a.GetCertificateRevocationList(); err == nil {
		t.Fatal("expired MTC CRL was exposed")
	}
}
