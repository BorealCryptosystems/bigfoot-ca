// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package softcas

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestMixedLifecycleAndClaims(t *testing.T) {
	pair, _ := composite.MLDSA44Ed25519.Name()
	slh := slhdsa.Profiles()[1].String()
	for _, profiles := range [][2]string{{pair, "Ed25519"}, {pair, "ML-DSA-65"}, {pair, slh}, {"Ed25519", pair}, {"ML-DSA-65", pair}, {slh, pair}} {
		t.Run(profiles[0]+"_to_"+profiles[1], func(t *testing.T) {
			svc, root := mixedTestIssuer(t, profiles[0])
			initial := mixedTestSubject(t, profiles[1])
			req := &apiv1.CreateCompositeCertificateRequest{
				Template: mixedTemplate(4, false), CSR: initial, Limits: mixedTestLimits, Lifetime: time.Hour,
			}
			first, err := svc.CreateCompositeCertificate(req)
			requireMixed(t, err)
			leaf, err := first.Certificate.Mixed()
			requireMixed(t, err)
			if _, err := first.Certificate.CompositeIssuer(); err == nil {
				t.Fatal("end entity accepted as issuer")
			}
			if _, err := apiv1.ParseMixedCertificate(root, mixedTestLimits); err == nil {
				t.Fatal("homogeneous issuer reclassified as mixed")
			}
			renew := &apiv1.RenewCompositeCertificateRequest{
				Template: mixedTemplate(5, false), OldCertificate: first.Certificate,
				Limits: mixedTestLimits, Lifetime: time.Hour,
			}
			next, err := svc.RenewCompositeCertificate(renew)
			requireMixed(t, err)
			renewed, err := next.Certificate.Mixed()
			requireMixed(t, err)
			if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) || renewed.SerialNumber.Int64() != 5 {
				t.Fatal("renewal changed SPKI or returned wrong serial")
			}
			renew.Template.SerialNumber = big.NewInt(6)
			renew.NewCSR = &initial
			if _, err := svc.RenewCompositeCertificate(renew); err == nil {
				t.Fatal("rekey reused subject key")
			}
			replacement := mixedTestSubject(t, profiles[1])
			renew.NewCSR = &replacement
			changed, err := svc.RenewCompositeCertificate(renew)
			requireMixed(t, err)
			rekeyed, err := changed.Certificate.Mixed()
			requireMixed(t, err)
			if bytes.Equal(leaf.RawSubjectPublicKeyInfo, rekeyed.RawSubjectPublicKeyInfo) || rekeyed.SerialNumber.Int64() != 6 {
				t.Fatal("incorrect rekey")
			}
			_, wrong := mixedTestIssuer(t, "Ed25519")
			renew.OldIssuerDER = wrong
			if _, err := svc.RenewCompositeCertificate(renew); err == nil {
				t.Fatal("unrelated old issuer accepted")
			}

			// Only the dedicated path may consume this SQL serial.
			req.Template.SerialNumber = new(big.Int).Lsh(big.NewInt(1), 128)
			if _, err := svc.CreateCompositeCertificate(req); err == nil {
				t.Fatal("native path consumed a reserved serial")
			}
			prepared, err := svc.PreparePreauthorizedIssuer()
			requireMixed(t, err)
			calls := 0
			var upper int
			claim := apiv1.PreauthorizedSignClaim{
				CSRHash: sha256.Sum256(initial.RawDER()), IssuerFingerprint: sha256.Sum256(root),
				Serial: req.Template.SerialNumber.String(),
				Begin: func() error {
					if upper == 0 {
						t.Fatal("private signing authorized before size check")
					}
					calls++
					if calls != 1 {
						return errors.New("claim already used")
					}
					return nil
				},
				CheckSize: func(leafBytes, chainBytes int) error {
					if chainBytes != len(root) || leafBytes <= 0 {
						t.Fatal("incorrect preflight bounds")
					}
					upper = leafBytes
					return nil
				},
			}
			for _, kind := range []string{"csr", "issuer", "serial", "size"} {
				bad := claim
				switch kind {
				case "csr":
					bad.CSRHash[0] ^= 1
				case "issuer":
					bad.IssuerFingerprint[0] ^= 1
				case "serial":
					bad.Serial = "9"
				case "size":
					bad.CheckSize = func(int, int) error { return errors.New("size rejected") }
				}
				if _, err := prepared.CreateCompositeCertificate(req, bad); err == nil || calls != 0 {
					t.Fatalf("invalid %s claim accepted", kind)
				}
			}
			reserved, err := prepared.CreateCompositeCertificate(req, claim)
			requireMixed(t, err)
			stored, err := reserved.Certificate.Mixed()
			requireMixed(t, err)
			if calls != 1 || len(stored.Raw) > upper || stored.SerialNumber.String() != claim.Serial ||
				!bytes.Equal(stored.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
				t.Fatal("reserved result differs")
			}
			if _, err := prepared.CreateCompositeCertificate(req, claim); err == nil || calls != 2 {
				t.Fatal("rejected claim reused")
			}
		})
	}
}
