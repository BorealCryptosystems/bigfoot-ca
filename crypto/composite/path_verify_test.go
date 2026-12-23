package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

type testPath struct {
	anchor          []byte
	path            [][]byte
	crls            [][]byte
	options         ChainOptions
	rootKey         *PrivateKey
	intermediateKey *PrivateKey
	root            *Certificate
	intermediate    *Certificate
}

func newTestPath(t testing.TB, profile Profile) testPath {
	return newTestPathWithDNS(t, profile, nil, nil)
}

func newTestPathWithDNS(t testing.TB, profile Profile, permitted, leafNames []string) testPath {
	t.Helper()
	return newProfilePath(t, profile, profile, profile, permitted, leafNames)
}

func newProfilePath(t testing.TB, rootProfile, issuerProfile, subjectProfile Profile, permitted, leafNames []string) testPath {
	t.Helper()
	now := time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC)
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	rootKey, err := Generate(rootProfile)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, err := rootKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rootDER, err := CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "path root"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootPublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseCertificate(rootDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediateKey, err := Generate(issuerProfile)
	if err != nil {
		t.Fatal(err)
	}
	intermediatePublic, err := intermediateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	intermediateDER, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "path intermediate"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomains:         permitted,
		PermittedDNSDomainsCritical: len(permitted) != 0,
	}, root, intermediatePublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := ParseCertificate(intermediateDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := Generate(subjectProfile)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, err := leafKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "path leaf"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    leafNames,
	}, intermediate, leafPublic, intermediateKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	rootCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
	}, root, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediateCRL, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
	}, intermediate, intermediateKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	return testPath{
		anchor: rootDER,
		path:   [][]byte{intermediateDER, leafDER},
		crls:   [][]byte{rootCRL, intermediateCRL},
		options: ChainOptions{
			Time: now, Purpose: x509.ExtKeyUsageServerAuth, DERLimits: limits,
			MaxCertificates: 3, MaxCRLs: 2, MaxPolicyWork: 10000, MaxNameWork: 10000,
		},
		rootKey: rootKey, intermediateKey: intermediateKey,
		root: root, intermediate: intermediate,
	}
}

func TestVerifyCompositeNameConstraints(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	allowed := newTestPathWithDNS(t, MLDSA44Ed25519, []string{"example.test"}, []string{"service.example.test"})
	if _, err := VerifyChain(allowed.anchor, allowed.path, allowed.crls, allowed.options); err != nil {
		t.Fatalf("permitted DNS name refused: %v", err)
	}
	forbidden := newTestPathWithDNS(t, MLDSA44Ed25519, []string{"example.test"}, []string{"service.other.test"})
	if _, err := VerifyChain(forbidden.anchor, forbidden.path, forbidden.crls, forbidden.options); !errors.Is(err, ErrChain) {
		t.Fatalf("outside DNS subtree accepted: %v", err)
	}
}

func TestVerifyCompositeChainAndCRLs(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			chain, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options)
			if err != nil || len(chain) != 3 {
				t.Fatalf("valid chain rejected: %v", err)
			}
			if chain[0].Profile() != profile || chain[2].Profile() != profile {
				t.Fatal("profile lost")
			}
		})
	}
}

func TestVerifyCompositeMixedProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newProfilePath(t, MLDSA44Ed25519, MLDSA65P256, MLDSA87P384, nil, nil)
	chain, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options)
	if err != nil || len(chain) != 3 {
		t.Fatalf("mixed chain rejected: %v", err)
	}
	if chain[1].Profile() != MLDSA44Ed25519 || chain[1].SubjectPublicKey().Profile() != MLDSA65P256 ||
		chain[2].Profile() != MLDSA65P256 || chain[2].SubjectPublicKey().Profile() != MLDSA87P384 {
		t.Fatal("signing algorithm confused with subject key")
	}
	if chain[2].VerifySignature(chain[0].SubjectPublicKey()) == nil {
		t.Fatal("leaf accepted under root instead of direct issuer")
	}
	foreign := newProfilePath(t, MLDSA44Ed25519, MLDSA65P256, MLDSA87P384, nil, nil)
	if _, err := VerifyChain(fixture.anchor, fixture.path, [][]byte{fixture.crls[0], foreign.crls[1]}, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("foreign CRL accepted: %v", err)
	}
}

func TestVerifyCompositeChainRefusals(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	check := func(name string, anchor []byte, path, crls [][]byte, options ChainOptions) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyChain(anchor, path, crls, options); !errors.Is(err, ErrChain) {
				t.Fatalf("expected chain refusal, got %v", err)
			}
		})
	}
	check("missing CRL", fixture.anchor, fixture.path, fixture.crls[:1], fixture.options)
	check("wrong CRL order", fixture.anchor, fixture.path, [][]byte{fixture.crls[1], fixture.crls[0]}, fixture.options)
	check("missing intermediate", fixture.anchor, fixture.path[1:], fixture.crls[1:], fixture.options)
	badPurpose := fixture.options
	badPurpose.Purpose = x509.ExtKeyUsageClientAuth
	check("wrong purpose", fixture.anchor, fixture.path, fixture.crls, badPurpose)
	badTime := fixture.options
	badTime.Time = badTime.Time.Add(25 * time.Hour)
	check("expired", fixture.anchor, fixture.path, fixture.crls, badTime)
	badLimit := fixture.options
	badLimit.MaxCertificates = 2
	check("path limit", fixture.anchor, fixture.path, fixture.crls, badLimit)
	badSignature := append([]byte(nil), fixture.path[1]...)
	badSignature[len(badSignature)-1] ^= 1
	check("altered signature", fixture.anchor, [][]byte{fixture.path[0], badSignature}, fixture.crls, fixture.options)
	revoked, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(3),
		ThisUpdate: fixture.options.Time.Add(-time.Minute),
		NextUpdate: fixture.options.Time.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(3), RevocationTime: fixture.options.Time.Add(-time.Minute),
		}},
	}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	check("revoked leaf", fixture.anchor, fixture.path, [][]byte{fixture.crls[0], revoked}, fixture.options)
}
