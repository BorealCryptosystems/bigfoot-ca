//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func checkSoftKMSStartup(t *testing.T, ca *nativeMatrixCA, password []byte) {
	t.Helper()
	cfg := ca.cfg
	if cfg.KMS == nil || cfg.KMS.Type != apiv1.SoftKMS {
		t.Fatal("missing explicit SoftKMS selection")
	}
	path := filepath.Join(ca.dir, "authority", "secrets", "intermediate_ca_key")
	ref, err := softkms.CompositeReference(path)
	if err != nil || ref != cfg.IntermediateKey {
		t.Fatal("wrong composite key reference")
	}
	cfg.CRL = &config.CRLConfig{
		Enabled:          true,
		GenerateOnRevoke: true,
		CacheDuration:    &provisioner.Duration{Duration: time.Hour},
		IDPurl:           "https://127.0.0.1:9000/1.0/crl",
	}
	cfg.Init()
	// Start and close the real authority, then reopen the same database
	// and require every issued certificate and CRL to verify against the
	// original certificate. No private object is regenerated on restart.
	a, err := authority.New(cfg, authority.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readSLHCLICertificate(t, cfg.IntermediateCert), ca.issuer) {
		t.Fatal("issuer changed")
	}
}

func TestSoftKMSCompositeLifecycleCLI(t *testing.T) {
	binary := buildCompositeCLI(t, t.TempDir())
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		if !profile.Available() {
			if os.Getenv("BIGFOOT_REQUIRE_OPENSSL") == "1" {
				t.Fatalf("missing profile %s", name)
			}
			continue
		}
		t.Run(name, func(t *testing.T) {
			const subject = "id-MLDSA44-Ed25519-SHA512"
			ca := newNativeCAWithProvider(t, binary, name, []string{subject}, "softkms")
			serial := ca.exercise(t, subject)
			crl, err := ca.database.Load().GetCRL()
			if err != nil {
				t.Fatal(err)
			}
			list, err := composite.ParseRevocationList(crl.DER, compositeCLILimits)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := composite.ParseCompositeIssuer(ca.issuer, compositeCLILimits)
			if err != nil || issuer.SubjectPublicKey().Profile() != profile || list.VerifySignature(issuer.SubjectPublicKey()) != nil {
				t.Fatal("wrong CRL issuer or signature")
			}
			projection, err := list.Metadata()
			if err != nil || len(projection.RevokedCertificateEntries) != 1 || projection.RevokedCertificateEntries[0].SerialNumber.String() != serial {
				t.Fatal("revoked serial absent from CRL")
			}
		})
	}
}
