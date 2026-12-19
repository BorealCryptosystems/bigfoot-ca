// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestVerifiedPublicTrustCurrentTrust(t *testing.T) {
	dir := t.TempDir()
	state, err := truststate.Open(filepath.Join(dir, "policy.db"),
		filepath.Join(dir, "anchor.db"), "current-trust-test", 1024)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	payload := []byte("current-trust-test-policy")
	digest := sha256.Sum256(payload)
	if err := state.Bootstrap(1, digest, payload,
		func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	crl := truststate.CRLHighWater{
		PolicyVersion: 1,
		PolicyDigest:  digest,
		Number:        1,
		DERHash:       sha256.Sum256([]byte("first-crl")),
	}
	if err := state.AdvancePublicCRL(crl); err != nil {
		t.Fatal(err)
	}
	snapshot, persistedCRL, err := state.PublicSnapshot()
	if err != nil || persistedCRL != crl {
		t.Fatalf("public state unavailable: %v", err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caID := []byte{0x81, 0xfd, 0x59, 1}
	issuerName, err := certificate.IssuerName(caID)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{
		RawSubject: issuerName, SubjectKeyId: caID,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	now := time.Now().UTC()
	crlDER, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
		}, issuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	verified := VerifiedPublicTrust{
		state: state, snapshot: snapshot, crl: crl,
		expires: time.Now().Add(time.Hour).Unix(),
		trust: certificate.Trust{
			Mode: certificate.TrustDirectKey,
			CAID: caID, MirrorID: []byte{0x81, 0xfd, 0x59, 2},
			LogNumber: 1, Purpose: x509.ExtKeyUsageServerAuth,
			DNSName: "example.test", Limits: certificate.DefaultLimits(),
			CAPublic:      caKey.Public().(*mldsa.PublicKey),
			MirrorPublic:  mirrorKey.Public().(*mldsa.PublicKey),
			CRLDER:        crlDER,
			Revocation:    certificate.RevocationCRLRequired,
			MaxCRLBytes:   1 << 20,
			MaxCRLEntries: 100,
			RevokedRanges: []certificate.SerialRange{{
				Start: big.NewInt(20), End: big.NewInt(30),
			}},
			MaxRevokedRanges: 1,
		},
	}
	current, err := verified.CurrentTrust()
	if err != nil || current.Now.IsZero() ||
		current.CAPublic == verified.trust.CAPublic ||
		current.MirrorPublic == verified.trust.MirrorPublic ||
		current.Validate() != nil {
		t.Fatalf("current trust was not copied: %v", err)
	}
	standaloneDER := publicTrustStandaloneFixture(t, now, caID,
		verified.trust.MirrorID, caKey, mirrorKey)
	if _, err := certificate.VerifyStandalone(standaloneDER, current); err != nil {
		t.Fatalf("returned trust cannot verify standalone: %v", err)
	}
	current.CAID[0] = 99
	current.MirrorID[0] = 99
	current.CRLDER[0] = 99
	current.RevokedRanges[0].Start.SetInt64(99)
	current.RevokedRanges[0].End.SetInt64(99)
	if verified.trust.CAID[0] != 0x81 ||
		verified.trust.MirrorID[0] != 0x81 ||
		verified.trust.CRLDER[0] != crlDER[0] ||
		verified.trust.RevokedRanges[0].Start.Int64() != 20 ||
		verified.trust.RevokedRanges[0].End.Int64() != 30 {
		t.Fatal("caller mutated authenticated trust snapshot")
	}
	staleCRL, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now.Add(-2 * time.Hour),
			NextUpdate: now.Add(-time.Hour),
		}, issuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	verified.trust.CRLDER = staleCRL
	if _, err := verified.CurrentTrust(); err == nil {
		t.Fatal("expired CRL handle was accepted")
	}
	verified.trust.CRLDER = crlDER
	if _, err := verified.CurrentTrust(); err != nil {
		t.Fatalf("fresh CRL was not restored: %v", err)
	}
	missingKey := verified
	missingKey.trust.CAPublic = nil
	if _, err := missingKey.CurrentTrust(); err == nil {
		t.Fatal("missing CA key was accepted")
	}
	missingRange := verified
	missingRange.trust.RevokedRanges = []certificate.SerialRange{{
		End: big.NewInt(30),
	}}
	if _, err := missingRange.CurrentTrust(); err == nil {
		t.Fatal("invalid revocation interval was accepted")
	}
	exactExpiry := verified
	exactExpiry.expires = time.Now().Unix()
	if _, err := exactExpiry.CurrentTrust(); err == nil {
		t.Fatal("policy at expiry was accepted")
	}
	crl.Number = 2
	crl.DERHash = sha256.Sum256([]byte("second-crl"))
	if err := state.AdvancePublicCRL(crl); err != nil {
		t.Fatal(err)
	}
	if _, err := verified.CurrentTrust(); err == nil {
		t.Fatal("stale CRL handle was accepted")
	}
	verified.crl = crl
	verified.expires = time.Now().Add(-time.Second).Unix()
	if _, err := verified.CurrentTrust(); err == nil {
		t.Fatal("expired policy handle was accepted")
	}
	verified.expires = time.Now().Add(time.Hour).Unix()
	if _, err := verified.CurrentTrust(); err != nil {
		t.Fatalf("updated CRL state was not accepted: %v", err)
	}
	newPolicy := []byte("new-authenticated-policy")
	if err := state.ApplyAuthenticated(2, newPolicy,
		func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := verified.CurrentTrust(); err == nil {
		t.Fatal("old handle survived policy update")
	}
	if _, err := (VerifiedPublicTrust{}).CurrentTrust(); err == nil {
		t.Fatal("empty trust handle was accepted")
	}
}

func publicTrustStandaloneFixture(t *testing.T, now time.Time,
	caID, mirrorID []byte, caKey, mirrorKey *mldsa.PrivateKey,
) []byte {
	t.Helper()
	caName, err := certificate.Name(caID)
	if err != nil {
		t.Fatal(err)
	}
	mirrorName, err := certificate.Name(mirrorID)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner(mirrorName, mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, spki, caID, 1, 0, certificate.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hash := merkle.LeafHash(entry)
	origin, err := certificate.LogOrigin(caID, 1)
	if err != nil {
		t.Fatal(err)
	}
	caSignature, err := caSigner.Sign(origin, 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSignature, err := mirrorSigner.Sign(origin, 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	der, err := certificate.Assemble(tbs, merkle.Proof{
		Subtree: merkle.Interval{Start: 0, End: 1},
		Signatures: []merkle.Cosignature{
			{ID: caID, Signature: caSignature.Bytes},
			{ID: mirrorID, Signature: mirrorSignature.Bytes},
		},
	}, certificate.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return der
}
