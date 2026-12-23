// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestKEMLeafRevocationStatus(t *testing.T) {
	for _, kind := range []string{"classical", "composite", "SLH"} {
		t.Run(kind, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC().Truncate(time.Second)
			tpl := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "KEM issuer"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3 * time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			limits := kemLimits()
			var rootDER []byte
			var classic crypto.Signer
			var combined *PrivateKey
			var err error
			switch kind {
			case "classical":
				_, classic, err = ed25519.GenerateKey(rand.Reader)
				check(err)
				rootDER, err = x509.CreateCertificate(rand.Reader, tpl, tpl, classic.Public(), classic)
			case "composite":
				combined, err = Generate(MLDSA44Ed25519)
				check(err)
				public, errKey := combined.PublicKey()
				check(errKey)
				rootDER, err = CreateCertificate(tpl, nil, public, combined, limits)
			case "SLH":
				profile, errProfile := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
				check(errProfile)
				classic, err = slhdsa.GenerateKey(rand.Reader, profile)
				check(err)
				rootDER, err = CreateSLHCertificateFromIssuer(tpl, nil, classic.Public(), classic, limits)
			}
			check(err)
			root, err := x509.ParseCertificate(rootDER)
			check(err)
			secret, err := mlkem.Generate(mlkem.Profile(compositekem.MLKEM768X25519))
			check(err)
			defer secret.Destroy()
			subject, err := secret.PublicKey()
			check(err)
			template := &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kem.example"},
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour),
				KeyUsage: x509.KeyUsageKeyEncipherment,
			}
			var der []byte
			if combined != nil {
				der, err = CreateCompositeKEMCertificate(template, rootDER, subject, combined, limits)
			} else {
				der, err = CreateKEMSubjectCertificateFromIssuer(template, rootDER, subject, classic, limits)
			}
			check(err)
			leaf, err := x509.ParseCertificate(der)
			check(err)
			chain := []*x509.Certificate{leaf}
			roots := []*x509.Certificate{root}
			check(VerifyKEMChain(chain, roots, now))
			list := &x509.RevocationList{Number: big.NewInt(4), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute)}
			sign := func() []byte {
				t.Helper()
				var crl []byte
				var signErr error
				switch kind {
				case "classical":
					crl, signErr = x509.CreateRevocationList(rand.Reader, list, root, classic)
				case "composite":
					crl, signErr = CreateRevocationList(list, root, combined, limits)
				case "SLH":
					crl, signErr = CreateSLHRevocationListFromIssuer(list, rootDER, classic, limits)
				}
				check(signErr)
				return crl
			}
			good := sign()
			check(VerifyKEMChainWithLeafCRL(chain, roots, now, good))
			if status, err := KEMLeafRevocationStatus(chain, roots, now, good); status != RevocationGood || err != nil {
				t.Fatalf("unrevoked: %v %v", status, err)
			}
			list.Number = big.NewInt(5)
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now.Add(-time.Minute)}}
			revoked := sign()
			if status, err := KEMLeafRevocationStatus(chain, roots, now, revoked); status != RevocationRevoked || err != nil {
				t.Fatalf("revoked: %v %v", status, err)
			}
			if VerifyKEMChainWithLeafCRL(chain, roots, now, revoked) == nil {
				t.Fatal("revoked certificate accepted")
			}
			// Expiration may affect the target, never the signer or the CRL.
			after := leaf.NotAfter.Add(time.Minute)
			if VerifyKEMChain(chain, roots, after) == nil {
				t.Fatal("expired leaf accepted as an active credential")
			}
			check(VerifyKEMRevocationTarget(chain, roots, after))
			if VerifyKEMRevocationTarget(chain, roots, root.NotAfter.Add(time.Minute)) == nil ||
				VerifyKEMRevocationTarget(chain, roots, leaf.NotBefore.Add(-time.Second)) == nil ||
				VerifyKEMRevocationTarget(chain, nil, after) == nil {
				t.Fatal("expired issuer, future leaf or absent anchor accepted")
			}
			tampered := *leaf
			tampered.Raw = bytes.Clone(leaf.Raw)
			tampered.Raw[len(tampered.Raw)-1] ^= 1
			if VerifyKEMRevocationTarget([]*x509.Certificate{&tampered}, roots, after) == nil {
				t.Fatal("expired target with an invalid signature accepted")
			}
			if status, err := KEMRevocationPublicationStatus(chain, roots, after, revoked); status != RevocationUnknown || err == nil {
				t.Fatal("stale CRL accepted after expiration")
			}
			list.Number = big.NewInt(6)
			list.ThisUpdate, list.NextUpdate = after.Add(-time.Second), after.Add(time.Minute)
			current := sign()
			if status, err := KEMRevocationPublicationStatus(chain, roots, after, current); status != RevocationRevoked || err != nil {
				t.Fatalf("current publication for expired target: %v %v", status, err)
			}
			if status, err := KEMLeafRevocationStatus(chain, roots, after, current); status != RevocationUnknown || err == nil {
				t.Fatal("expired leaf accepted for ordinary status verification")
			}
			bad := bytes.Clone(revoked)
			bad[len(bad)-1] ^= 1
			for _, test := range []struct {
				raw     []byte
				at      time.Time
				anchors []*x509.Certificate
			}{
				{nil, now, roots}, {bad, now, roots}, {revoked, now.Add(2 * time.Minute), roots}, {revoked, now, nil},
			} {
				if status, err := KEMLeafRevocationStatus(chain, test.anchors, test.at, test.raw); status != RevocationUnknown || err == nil {
					t.Fatalf("invalid proof: %v %v", status, err)
				}
			}
		})
	}
}
