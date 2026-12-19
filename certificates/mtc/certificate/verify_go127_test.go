// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func testSignedStandalone(t *testing.T) ([]byte, Trust, []byte, *mldsa.PrivateKey) {
	der, trust, entry, caKey, _ := testSignedStandaloneAt(t,
		time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	return der, trust, entry, caKey
}

func testSignedStandaloneAt(t *testing.T, now time.Time) (
	[]byte, Trust, []byte, *mldsa.PrivateKey, ed25519.PrivateKey,
) {
	return testSignedStandaloneForPurpose(t, now, x509.ExtKeyUsageServerAuth)
}

func testSignedStandaloneForPurpose(t *testing.T, now time.Time,
	purpose x509.ExtKeyUsage,
) ([]byte, Trust, []byte, *mldsa.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	caID := []byte{0x81, 0xfd, 0x59, 1}
	mirrorID := []byte{0x81, 0xfd, 0x59, 2}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caName, _ := Name(caID)
	mirrorName, _ := Name(mirrorID)
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner(mirrorName, mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{purpose},
	}
	entry, tbs, err := BuildEntry(template, spki, caID, 1, 0, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	hash := merkle.LeafHash(entry)
	origin, _ := LogOrigin(caID, 1)
	caSignature, err := caSigner.Sign(origin, 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSignature, err := mirrorSigner.Sign(origin, 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	proof := merkle.Proof{
		Subtree: merkle.Interval{Start: 0, End: 1},
		Signatures: []merkle.Cosignature{
			{ID: caID, Signature: caSignature.Bytes},
			{ID: mirrorID, Signature: mirrorSignature.Bytes},
		},
	}
	der, err := Assemble(tbs, proof, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust{
		Mode: TrustDirectKey,
		CAID: caID, MirrorID: mirrorID, LogNumber: 1,
		CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
		Now: now, Purpose: purpose,
		DNSName: "example.test", Revocation: RevocationByPolicyNotRequired,
		Limits: testLimits(),
	}
	return der, trust, entry, caKey, private
}

func TestVerifyStandaloneReferencePolicy(t *testing.T) {
	der, trust, _, _ := testSignedStandalone(t)
	if _, err := VerifyStandalone(der, trust); err != nil {
		t.Fatal(err)
	}
	otherCA, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	wrong := trust
	wrong.CAPublic = otherCA.Public().(*mldsa.PublicKey)
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("different pinned CA key accepted")
	}
	wrong = trust
	wrong.CAID = []byte{0x81, 0xfd, 0x59, 3}
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("different CA ID accepted")
	}
	wrong = trust
	wrong.LogNumber++
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("different log number accepted")
	}
	wrong = trust
	wrong.Mode = TrustModeUnspecified
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("unspecified trust mode accepted")
	}
	wrong = trust
	wrong.CACertificateDER = []byte{1}
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("direct trust accepted an unverified CA certificate")
	}
	wrong = trust
	wrong.Mode = TrustPKIX
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("PKIX trust fell back to a pinned key without a CA certificate")
	}
	wrong.CACertificateDER = []byte{1}
	wrong.Roots = x509.NewCertPool()
	wrong.MaxChainCertificates = 2
	wrong.MaxChainBytes = 1024
	wrong.MaxNameWork = 1
	wrong.MaxPolicyWork = 1
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("invalid PKIX chain fell back to direct trust")
	}
	wrong = trust
	wrong.DNSName = "other.test"
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("wrong hostname accepted")
	}
	wrong = trust
	wrong.RevokedRanges = []SerialRange{{
		Start: new(big.Int).SetUint64(1 << 48),
		End:   new(big.Int).SetUint64(1<<48 + 1),
	}}
	wrong.MaxRevokedRanges = 1
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("revoked range accepted")
	}
	safe := trust
	safe.RevokedRanges = []SerialRange{{
		Start: big.NewInt(1), End: big.NewInt(2),
	}}
	safe.MaxRevokedRanges = 1
	if _, err := VerifyStandalone(der, safe); err != nil {
		t.Fatalf("exact range-count bound rejected: %v", err)
	}
	safe.RevokedRanges = append(safe.RevokedRanges, SerialRange{
		Start: big.NewInt(2), End: big.NewInt(3),
	})
	if _, err := VerifyStandalone(der, safe); err == nil {
		t.Fatal("extra revoked range accepted")
	}
	safe.MaxRevokedRanges = 2
	if _, err := VerifyStandalone(der, safe); err != nil {
		t.Fatalf("two ranges with bound two rejected: %v", err)
	}
	wrong = trust
	wrong.MirrorPublic = wrong.CAPublic
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("same CA and mirror key accepted")
	}
	wrong = trust
	wrong.Now = trust.Now.Add(2 * time.Hour)
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("expired certificate accepted")
	}
	wrong = trust
	wrong.Revocation = RevocationUnspecified
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("unspecified revocation policy accepted")
	}
}

func TestVerifyStandaloneForLifecycleDefersOnlyLeafExpiry(t *testing.T) {
	der, trust, _, _ := testSignedStandalone(t)
	trust.Now = trust.Now.Add(2 * time.Hour)
	if _, err := VerifyStandalone(der, trust); err == nil {
		t.Fatal("ordinary verification accepted expired MTC leaf")
	}
	if _, err := VerifyStandaloneForLifecycle(der, trust); err != nil {
		t.Fatalf("lifecycle verification rejected expired leaf: %v", err)
	}
	broken := append([]byte(nil), der...)
	broken[len(broken)-1] ^= 1
	if _, err := VerifyStandaloneForLifecycle(broken, trust); err == nil {
		t.Fatal("lifecycle verification accepted altered proof")
	}
	trust.Now = trust.Now.Add(-4 * time.Hour)
	if _, err := VerifyStandaloneForLifecycle(der, trust); err == nil {
		t.Fatal("lifecycle verification accepted not-yet-valid leaf")
	}
}

func TestVerifyStandaloneDirectCRL(t *testing.T) {
	der, trust, _, caKey := testSignedStandalone(t)
	// The key is distinct from the one used in the certificate proof, so a
	// CRL signed by it must be refused under the configured CA key.
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	issuerName, _ := IssuerName(trust.CAID)
	issuer := &x509.Certificate{
		RawSubject:            issuerName,
		SubjectKeyId:          trust.CAID,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	list, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: trust.Now.Add(-time.Minute),
		NextUpdate: trust.Now.Add(time.Hour),
	}, issuer, other)
	if err != nil {
		t.Fatal(err)
	}
	trust.Revocation = RevocationCRLRequired
	trust.CRLDER = list
	trust.MaxCRLBytes = 1 << 20
	trust.MaxCRLEntries = 1000
	if _, err := VerifyStandalone(der, trust); err == nil {
		t.Fatal("wrong CRL signer accepted")
	}
	valid, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: trust.Now.Add(-time.Minute),
		NextUpdate: trust.Now.Add(time.Hour),
	}, issuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	trust.CRLDER = valid
	if _, err := VerifyStandalone(der, trust); err != nil {
		t.Fatalf("valid direct CRL rejected: %v", err)
	}
	exactBytes := trust
	exactBytes.MaxCRLBytes = len(valid)
	if _, err := VerifyStandalone(der, exactBytes); err != nil {
		t.Fatalf("exact CRL byte bound rejected: %v", err)
	}
	tooSmall := trust
	tooSmall.MaxCRLBytes = len(valid) - 1
	if _, err := VerifyStandalone(der, tooSmall); err == nil {
		t.Fatal("oversized CRL accepted")
	}
	safeEntries, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number: big.NewInt(5), ThisUpdate: trust.Now.Add(-time.Minute),
			NextUpdate: trust.Now.Add(time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{
				{SerialNumber: big.NewInt(1), RevocationTime: trust.Now.Add(-2 * time.Minute)},
				{SerialNumber: big.NewInt(2), RevocationTime: trust.Now.Add(-2 * time.Minute)},
			},
		}, issuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	entryBound := trust
	entryBound.CRLDER = safeEntries
	entryBound.MaxCRLEntries = 2
	if _, err := VerifyStandalone(der, entryBound); err != nil {
		t.Fatalf("exact CRL entry bound rejected: %v", err)
	}
	entryBound.MaxCRLEntries = 1
	if _, err := VerifyStandalone(der, entryBound); err == nil {
		t.Fatal("extra CRL entry accepted")
	}
	scoped, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(4), ThisUpdate: trust.Now.Add(-time.Minute),
		NextUpdate: trust.Now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true,
			Value: []byte{0x30, 0x00},
		}},
	}, issuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	trust.CRLDER = scoped
	if _, err := VerifyStandalone(der, trust); err == nil {
		t.Fatal("scoped CRL accepted as complete direct CRL")
	}
	trust.CRLDER = valid
	stale := trust
	stale.Now = trust.Now.Add(2 * time.Hour)
	if _, err := VerifyStandalone(der, stale); err == nil {
		t.Fatal("stale CRL accepted")
	}
	serial := new(big.Int).SetUint64(1 << 48)
	revoked, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(3), ThisUpdate: trust.Now.Add(-time.Minute),
		NextUpdate: trust.Now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: serial, RevocationTime: trust.Now.Add(-time.Minute),
		}},
	}, issuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	trust.CRLDER = revoked
	if _, err := VerifyStandalone(der, trust); err == nil {
		t.Fatal("revoked certificate accepted")
	}
}

func TestVerifyStandaloneWithMTCACertificateChain(t *testing.T) {
	der, trust, _, caKey := testSignedStandalone(t)
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		NotBefore:             trust.Now.Add(-time.Hour),
		NotAfter:              trust.Now.Add(4 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	trust.Roots = x509.NewCertPool()
	trust.Roots.AddCert(root)
	trust.MaxChainCertificates = 3
	trust.MaxChainBytes = 256 << 10
	trust.MaxNameWork = 10000
	trust.MaxPolicyWork = 10000
	name, err := IssuerName(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	makeCA := func(permitted string, minSerial uint64,
		includeMTC, canSignCRL bool,
	) []byte {
		t.Helper()
		usage := x509.KeyUsageCertSign
		if canSignCRL {
			usage |= x509.KeyUsageCRLSign
		}
		caTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(101), RawSubject: name,
			NotBefore:             trust.Now.Add(-time.Hour),
			NotAfter:              trust.Now.Add(3 * time.Hour),
			SubjectKeyId:          trust.CAID,
			KeyUsage:              usage,
			BasicConstraintsValid: true, IsCA: true,
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         []string{permitted},
		}
		if includeMTC {
			capability, err := asn1.Marshal(struct {
				Algorithm struct{ OID asn1.ObjectIdentifier }
				Min       *big.Int
				Max       *big.Int
			}{
				Algorithm: struct{ OID asn1.ObjectIdentifier }{mldsa44AlgorithmOID},
				Min:       new(big.Int).SetUint64(minSerial),
				Max:       new(big.Int).SetUint64(1<<48 + 10),
			})
			if err != nil {
				t.Fatal(err)
			}
			caTemplate.ExtraExtensions = []pkix.Extension{{
				Id: mtc.CertificationAuthoritySHA256OID(), Critical: true, Value: capability,
			}}
		}
		encoded, err := x509.CreateCertificate(rand.Reader, caTemplate,
			root, caKey.Public(), rootPrivate)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	trust.CACertificateDER = makeCA("example.test", 1<<48, true, true)
	trust.Mode = TrustPKIX
	if _, err := VerifyStandalone(der, trust); err != nil {
		t.Fatalf("valid CA path rejected: %v", err)
	}
	sameKeyRootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoot, err := x509.ParseCertificate(sameKeyRootDER)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyCATemplate := &x509.Certificate{
		SerialNumber:                big.NewInt(102),
		RawSubject:                  name,
		NotBefore:                   trust.Now.Add(-time.Hour),
		NotAfter:                    trust.Now.Add(3 * time.Hour),
		SubjectKeyId:                trust.CAID,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"example.test"},
	}
	capability, err := EncodeMTCACapability(1, 11)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyCATemplate.ExtraExtensions = []pkix.Extension{{
		Id:       mtc.CertificationAuthoritySHA256OID(),
		Critical: true,
		Value:    capability,
	}}
	sameKeyCADER, err := x509.CreateCertificate(rand.Reader,
		sameKeyCATemplate, sameKeyRoot, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyCA, err := x509.ParseCertificate(sameKeyCADER)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoots := x509.NewCertPool()
	sameKeyRoots.AddCert(sameKeyRoot)
	pathCandidate := *sameKeyCA
	pathCandidate.UnhandledCriticalExtensions = nil
	if _, err := pathCandidate.Verify(x509.VerifyOptions{
		Roots:       sameKeyRoots,
		CurrentTime: trust.Now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("same-key CA fixture lacks a valid PKIX path: %v", err)
	}
	sameKeyTrust := trust
	sameKeyTrust.Roots = sameKeyRoots
	sameKeyTrust.CACertificateDER = sameKeyCADER
	if _, err := VerifyStandalone(der, sameKeyTrust); err == nil {
		t.Fatal("PKIX mode accepted an MTC CA signed by its cosigner key")
	}
	intermediatePublic, intermediatePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(103),
		NotBefore:             trust.Now.Add(-time.Hour),
		NotAfter:              trust.Now.Add(4 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader,
		intermediateTemplate, sameKeyRoot, intermediatePublic, caKey)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		t.Fatal(err)
	}
	upperSignerCADER, err := x509.CreateCertificate(rand.Reader,
		sameKeyCATemplate, intermediate, caKey.Public(), intermediatePrivate)
	if err != nil {
		t.Fatal(err)
	}
	upperSignerCA, err := x509.ParseCertificate(upperSignerCADER)
	if err != nil {
		t.Fatal(err)
	}
	pathCandidate = *upperSignerCA
	pathCandidate.UnhandledCriticalExtensions = nil
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate)
	upperChains, err := pathCandidate.Verify(x509.VerifyOptions{
		Roots:         sameKeyRoots,
		Intermediates: intermediates,
		CurrentTime:   trust.Now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil || len(upperChains) == 0 {
		t.Fatalf("three-certificate same-key fixture lacks a valid PKIX path: %v", err)
	}
	if mtcPathSignerKeysDistinct(upperChains[0], trust.CAPublic) {
		t.Fatal("cosigner key accepted as an upper PKIX signer")
	}
	upperSignerTrust := trust
	upperSignerTrust.Roots = sameKeyRoots
	upperSignerTrust.IntermediateDER = [][]byte{intermediateDER}
	upperSignerTrust.CACertificateDER = upperSignerCADER
	upperSignerTrust.MaxChainCertificates = 4
	if _, err := VerifyStandalone(der, upperSignerTrust); err == nil {
		t.Fatal("PKIX mode accepted an upper certificate signed by the cosigner key")
	}
	expiredLeaf := trust
	expiredLeaf.Now = trust.Now.Add(2 * time.Hour)
	if _, err := VerifyStandalone(der, expiredLeaf); err == nil {
		t.Fatal("ordinary PKIX verification accepted expired leaf")
	}
	if _, err := VerifyStandaloneForLifecycle(der, expiredLeaf); err != nil {
		t.Fatalf("lifecycle PKIX check rejected expired leaf: %v", err)
	}
	expiredCA := trust
	expiredCA.Now = trust.Now.Add(3*time.Hour + time.Second)
	if _, err := VerifyStandaloneForLifecycle(der, expiredCA); err == nil {
		t.Fatal("lifecycle verification accepted expired CA")
	}
	otherCA, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := trust
	wrongKey.CAPublic = otherCA.Public().(*mldsa.PublicKey)
	if _, err := VerifyStandalone(der, wrongKey); err == nil {
		t.Fatal("PKIX mode accepted a pinned key different from CA SPKI")
	}
	shortChain := trust
	shortChain.MaxChainCertificates = 2
	if _, err := VerifyStandalone(der, shortChain); err == nil {
		t.Fatal("chain exceeding certificate-count bound accepted")
	}
	maxDER := max(len(der), len(rootDER), len(trust.CACertificateDER))
	exactChainBytes := trust
	exactChainBytes.MaxChainBytes = maxDER
	if _, err := VerifyStandalone(der, exactChainBytes); err != nil {
		t.Fatalf("exact chain DER bound rejected: %v", err)
	}
	exactChainBytes.MaxChainBytes--
	if _, err := VerifyStandalone(der, exactChainBytes); err == nil {
		t.Fatal("chain exceeding DER bound accepted")
	}
	for _, budget := range []struct {
		name string
		set  func(*Trust, int)
	}{
		{name: "name", set: func(v *Trust, n int) { v.MaxNameWork = n }},
		{name: "policy", set: func(v *Trust, n int) { v.MaxPolicyWork = n }},
	} {
		t.Run(budget.name+"-work-bound", func(t *testing.T) {
			low, high := 1, 10000
			for low < high {
				middle := low + (high-low)/2
				candidate := trust
				budget.set(&candidate, middle)
				if _, err := VerifyStandalone(der, candidate); err == nil {
					high = middle
				} else {
					low = middle + 1
				}
			}
			exact := trust
			budget.set(&exact, low)
			if _, err := VerifyStandalone(der, exact); err != nil {
				t.Fatalf("minimum accepted work budget %d rejected: %v", low, err)
			}
			if low > 1 {
				budget.set(&exact, low-1)
				if _, err := VerifyStandalone(der, exact); err == nil {
					t.Fatalf("insufficient work budget %d accepted", low-1)
				}
			}
		})
	}
	issuerName, err := IssuerName(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	crlIssuer := &x509.Certificate{
		RawSubject: issuerName, SubjectKeyId: trust.CAID,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: trust.Now.Add(-time.Minute),
		NextUpdate: trust.Now.Add(time.Hour),
	}, crlIssuer, caKey)
	if err != nil {
		t.Fatal(err)
	}
	withCRL := trust
	withCRL.Revocation = RevocationCRLRequired
	withCRL.CRLDER = crlDER
	withCRL.MaxCRLBytes = 1 << 20
	withCRL.MaxCRLEntries = 1000
	if _, err := VerifyStandalone(der, withCRL); err != nil {
		t.Fatalf("valid CRL-signing CA rejected: %v", err)
	}
	withoutCRLUsage := withCRL
	withoutCRLUsage.CACertificateDER = makeCA("example.test", 1<<48,
		true, false)
	if _, err := VerifyStandalone(der, withoutCRLUsage); err == nil {
		t.Fatal("CA without cRLSign accepted to validate its CRL")
	}
	wrong := trust
	wrong.CACertificateDER = makeCA("other.test", 1<<48, true, true)
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("name-constrained CA accepted different leaf")
	}
	wrong = trust
	wrong.CACertificateDER = makeCA("example.test", 1<<48+1, true, true)
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("serial outside CA interval accepted")
	}
	wrong = trust
	wrong.CACertificateDER = makeCA("example.test", 1<<48, false, true)
	if _, err := VerifyStandalone(der, wrong); err == nil {
		t.Fatal("CA without critical MTC extension accepted")
	}
}
