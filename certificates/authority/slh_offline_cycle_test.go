// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type invalidSLHOfflineSigner struct {
	public crypto.PublicKey
}

func (signer invalidSLHOfflineSigner) Public() crypto.PublicKey {
	return signer.public
}

func (invalidSLHOfflineSigner) Sign(io.Reader, []byte,
	crypto.SignerOpts,
) ([]byte, error) {
	return []byte{0}, nil
}

func TestSLHOfflineOldKeyAndPath(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	rootDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "offline root"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}, nil, rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "offline leaf"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, rootDER, leafKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{
		config:        &config.Config{},
		rootX509Certs: []*x509.Certificate{root},
	}
	chain := [][]byte{leafDER, rootDER}
	if _, issuer, err := a.verifySLHOfflineOldCertificate(chain, limits); err != nil ||
		!bytes.Equal(issuer, rootDER) {
		options := composite.ChainOptions{
			Time: now, Purpose: x509.ExtKeyUsageClientAuth,
			DERLimits: limits, MaxCertificates: maxCompositeIssuerCertificates + 1,
			MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
		}
		_, directErr := composite.VerifySLHChainWithoutRevocation(
			rootDER, [][]byte{leafDER}, options)
		_, pathErr := verifySLHProofV1Path(rootDER, [][]byte{leafDER}, options,
			slhProofAuthentication)
		t.Fatalf("valid offline old certificate path refused: %v (direct=%v, path=%v)",
			err, directErr, pathErr)
	}
	if err := proveSLHOfflineOldKey(leafDER, leafKey, limits); err != nil {
		t.Fatalf("valid old-key proof refused: %v", err)
	}
	if err := proveSLHOfflineOldKey(leafDER, rootKey, limits); err == nil {
		t.Fatal("wrong old key accepted")
	}
	if err := proveSLHOfflineOldKey(leafDER,
		invalidSLHOfflineSigner{public: leafKey.PublicKey()}, limits); err == nil {
		t.Fatal("invalid signature from matching public key accepted")
	}
	replacementKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	replacementDER, err := composite.CreateSLHCertificateRequest(
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "offline leaf"}},
		replacementKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	tamperedSLH := bytes.Clone(replacementDER)
	tamperedSLH[len(tamperedSLH)-1] ^= 1
	if _, err := a.RenewSLHOffline(context.Background(), chain, leafKey,
		tamperedSLH, limits); err == nil ||
		!strings.Contains(err.Error(), "replacement CSR") {
		t.Fatalf("tampered SLH CSR did not fail at the API boundary: %v", err)
	}
	_, classicalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "offline leaf"}},
		classicalKey)
	if err != nil {
		t.Fatal(err)
	}
	tamperedClassical := bytes.Clone(classicalDER)
	tamperedClassical[len(tamperedClassical)-1] ^= 1
	if _, err := a.RenewSLHOffline(context.Background(), chain, leafKey,
		tamperedClassical, limits); err == nil ||
		!strings.Contains(err.Error(), "replacement CSR") {
		t.Fatalf("tampered classical CSR did not fail at the API boundary: %v", err)
	}
	classicalPublic, classicalLeafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalLeafDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(4),
			Subject:      pkix.Name{CommonName: "offline server leaf"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, rootDER, classicalPublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, issuer, err := a.verifySLHOfflineOldCertificate(
		[][]byte{classicalLeafDER, rootDER}, limits); err != nil ||
		!bytes.Equal(issuer, rootDER) {
		t.Fatalf("classical subject under SLH issuer refused: %v", err)
	}
	if err := proveSLHOfflineOldKey(classicalLeafDER,
		classicalLeafKey, limits); err != nil {
		t.Fatalf("classical subject old-key proof refused: %v", err)
	}

	tooSmall := limits
	tooSmall.MaxBytes = len(leafDER) + len(rootDER) - 1
	if _, _, err := a.verifySLHOfflineOldCertificate(chain, tooSmall); err == nil {
		t.Fatal("aggregate certificate limit was not enforced")
	}
	otherKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	otherRootDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber:          big.NewInt(3),
			Subject:               pkix.Name{CommonName: "untrusted root"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}, nil, otherKey.PublicKey(), otherKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot, err := x509.ParseCertificate(otherRootDER)
	if err != nil {
		t.Fatal(err)
	}
	a.rootX509Certs = []*x509.Certificate{otherRoot}
	if _, _, err := a.verifySLHOfflineOldCertificate(chain, limits); err == nil {
		t.Fatal("untrusted old certificate path accepted")
	}
	changedLeaf := bytes.Clone(leafDER)
	changedLeaf[len(changedLeaf)-1] ^= 1
	a.rootX509Certs = []*x509.Certificate{root}
	if _, _, err := a.verifySLHOfflineOldCertificate(
		[][]byte{changedLeaf, rootDER}, limits); err == nil {
		t.Fatal("modified old certificate accepted")
	}
}

func TestSLHOfflineRenewalUsesPermittedEKU(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	now := time.Now().UTC()
	rootDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber:          big.NewInt(10),
			Subject:               pkix.Name{CommonName: "server-only root"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(11),
			Subject:      pkix.Name{CommonName: "dual-use leaf"},
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{
				x509.ExtKeyUsageClientAuth,
				x509.ExtKeyUsageServerAuth,
			},
		}, rootDER, leafKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{
		config:        &config.Config{},
		rootX509Certs: []*x509.Certificate{root},
	}
	if _, _, err := a.verifySLHOfflineOldCertificate(
		[][]byte{leafDER, rootDER}, limits); err != nil {
		t.Fatalf("renewal path with second permitted EKU refused: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	policy := (&config.Config{}).EffectiveSLHProofPolicy()
	record := &db.SLHProofCertificateRecord{
		LeafDER: leafDER,
		Chains: []db.SLHProofIssuerChain{{
			IssuerDER: [][]byte{rootDER},
			Origin:    db.SLHProofLocalCertificate,
		}},
	}
	verified, err := validateSLHRenewalStoredPath(record,
		slhProofV1Anchors{local: [][]byte{rootDER}}, policy,
		composite.ChainOptions{
			Time:            now,
			DERLimits:       limits,
			MaxCertificates: policy.MaxCertificates + 1,
			MaxCRLs:         1,
			MaxPolicyWork:   10000,
			MaxNameWork:     10000,
		}, leaf)
	if err != nil || verified.leaf == nil ||
		!bytes.Equal(verified.leaf.Raw, leafDER) {
		t.Fatalf("HTTP renewal path with second permitted EKU refused: %v", err)
	}
}

func TestSLHRenewalWithUnknownOnlyEKU(t *testing.T) {
	profile := slhdsa.Profiles()[0]
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{
		MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
	}
	now := time.Now().UTC()
	rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "renewal root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(21), Subject: pkix.Name{CommonName: "unknown-use leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4}},
	}, rootDER, leafKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{
		config: &config.Config{}, rootX509Certs: []*x509.Certificate{root},
	}
	t.Run("offline", func(t *testing.T) {
		if _, _, err := a.verifySLHOfflineOldCertificate(
			[][]byte{leafDER, rootDER}, limits); err != nil {
			t.Fatalf("purpose-neutral renewal path refused: %v", err)
		}
	})
	t.Run("HTTP", func(t *testing.T) {
		policy := (&config.Config{}).EffectiveSLHProofPolicy()
		record := &db.SLHProofCertificateRecord{
			LeafDER: leafDER,
			Chains: []db.SLHProofIssuerChain{{
				IssuerDER: [][]byte{rootDER}, Origin: db.SLHProofLocalCertificate,
			}},
		}
		verified, err := validateSLHRenewalStoredPath(record,
			slhProofV1Anchors{local: [][]byte{rootDER}}, policy,
			composite.ChainOptions{
				Time: now, DERLimits: limits,
				MaxCertificates: policy.MaxCertificates + 1,
				MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
			}, leaf)
		if err != nil || verified.leaf == nil ||
			!bytes.Equal(verified.leaf.Raw, leafDER) {
			t.Fatalf("purpose-neutral renewal path refused: %v", err)
		}
	})
	withoutDigitalSignature, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(22),
			Subject:      pkix.Name{CommonName: "non-signing leaf"},
			NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage:           x509.KeyUsageContentCommitment,
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4}},
		}, rootDER, leafKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("offline rejects non-signing leaf", func(t *testing.T) {
		if _, _, err := a.verifySLHOfflineOldCertificate(
			[][]byte{withoutDigitalSignature, rootDER}, limits); err == nil {
			t.Fatal("offline proof accepted a leaf without digitalSignature")
		}
	})
	t.Run("HTTP rejects non-signing leaf", func(t *testing.T) {
		parsed, err := x509.ParseCertificate(withoutDigitalSignature)
		if err != nil {
			t.Fatal(err)
		}
		policy := (&config.Config{}).EffectiveSLHProofPolicy()
		record := &db.SLHProofCertificateRecord{
			LeafDER: withoutDigitalSignature,
			Chains: []db.SLHProofIssuerChain{{
				IssuerDER: [][]byte{rootDER}, Origin: db.SLHProofLocalCertificate,
			}},
		}
		if _, err := validateSLHRenewalStoredPath(record,
			slhProofV1Anchors{local: [][]byte{rootDER}}, policy,
			composite.ChainOptions{
				Time: now, DERLimits: limits,
				MaxCertificates: policy.MaxCertificates + 1,
				MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
			}, parsed); err == nil {
			t.Fatal("HTTP proof accepted a leaf without digitalSignature")
		}
	})
}
