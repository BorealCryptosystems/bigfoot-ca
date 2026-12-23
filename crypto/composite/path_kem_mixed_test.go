// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestKEMSuppliedMixedChains(t *testing.T) {
	for _, rootKind := range []string{"classical", "composite"} {
		t.Run(rootKind+"-root", func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC().Truncate(time.Second)
			limits := kemLimits()
			classicPublic, classic, err := ed25519.GenerateKey(rand.Reader)
			check(err)
			defer clear(classic)
			pair, err := Generate(MLDSA44Ed25519)
			check(err)
			defer pair.Destroy()
			public, err := pair.PublicKey()
			check(err)
			classicSPKI, err := x509.MarshalPKIXPublicKey(classicPublic)
			check(err)
			compositeSPKI, err := MarshalSubjectPublicKeyInfo(public, limits)
			check(err)
			rootTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "Root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(24 * time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			var rootDER []byte
			if rootKind == "classical" {
				rootDER, err = x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, classicPublic, classic)
			} else {
				rootDER, err = CreateCertificate(rootTemplate, nil, public, pair, limits)
			}
			check(err)
			root, err := x509.ParseCertificate(rootDER)
			check(err)
			intermediate := *rootTemplate
			intermediate.Subject = pkix.Name{CommonName: "Intermediate"}
			intermediate.AuthorityKeyId = root.SubjectKeyId
			intermediate.MaxPathLenZero = true
			intermediate.NotAfter = now.Add(12 * time.Hour)
			outer, err := splitSequence(rootDER)
			check(err)
			algorithm := outer[1].full
			spki := classicSPKI
			if rootKind == "classical" {
				spki = compositeSPKI
			}
			tbs, err := MarshalUnsignedX509Template(&intermediate, root.RawSubject, spki, algorithm, 2, limits)
			check(err)
			var signature []byte
			if rootKind == "classical" {
				signature = ed25519.Sign(classic, tbs)
			} else {
				signature, err = pair.Sign(tbs, nil)
				check(err)
			}
			issuerDER, err := boundedSequence(limits, tbs, algorithm, wrapDER(3, append([]byte{0}, signature...)))
			check(err)
			issuer, err := x509.ParseCertificate(issuerDER)
			check(err)
			anchors := []*x509.Certificate{root}
			_, err = VerifyKEMIssuerChain([][]byte{issuerDER}, anchors, now)
			check(err)
			key, err := mlkem.Generate(mlkem.MLKEM768)
			check(err)
			defer key.Destroy()
			subject, err := key.PublicKey()
			check(err)
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(3),
				Subject:      pkix.Name{CommonName: "leaf.example"},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageKeyEncipherment,
			}
			var leafDER []byte
			if rootKind == "classical" {
				leafDER, err = CreateCompositeKEMCertificate(leafTemplate, issuerDER, subject, pair, limits)
			} else {
				leafDER, err = CreateKEMSubjectCertificateFromIssuer(leafTemplate, issuerDER, subject, classic, limits)
			}
			check(err)
			leaf, err := x509.ParseCertificate(leafDER)
			check(err)
			chain := []*x509.Certificate{leaf, issuer, root}
			check(VerifyKEMChain(chain, anchors, now))
			check(VerifyKEMChain(chain[:2], anchors, now))
			afterExpiry := leaf.NotAfter.Add(time.Minute)
			check(VerifyKEMRevocationTarget(chain, anchors, afterExpiry))
			check(VerifyKEMRevocationTarget(chain[:2], anchors, afterExpiry))
			if VerifyKEMRevocationTarget(chain, anchors, issuer.NotAfter.Add(time.Minute)) == nil {
				t.Fatal("expired intermediate accepted with a current root")
			}
			if VerifyKEMChain(chain, nil, now) == nil || VerifyKEMChain(chain, []*x509.Certificate{leaf}, now) == nil {
				t.Fatal("accepted a supplied chain without a configured trust anchor")
			}
			altered := append([]byte(nil), issuerDER...)
			altered[len(altered)-1] ^= 1
			bad, err := x509.ParseCertificate(altered)
			check(err)
			if VerifyKEMChain([]*x509.Certificate{leaf, bad}, anchors, now) == nil ||
				VerifyKEMRevocationTarget([]*x509.Certificate{leaf, bad}, anchors, afterExpiry) == nil {
				t.Fatal("accepted a modified intermediate signature")
			}
		})
	}
}
