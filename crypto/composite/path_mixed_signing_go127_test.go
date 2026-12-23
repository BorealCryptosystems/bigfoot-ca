// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func mixedCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mixedKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch kind {
	case "Ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "RSA":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ECDSA":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ML-DSA":
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "SLH-DSA", "HashSLH-DSA":
		mode := slhdsa.Pure
		if kind == "HashSLH-DSA" {
			mode = slhdsa.Hash
		}
		p, e := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		mixedCheck(t, e)
		key, err = slhdsa.GenerateKey(rand.Reader, p)
	default:
		t.Fatal("unexpected key type")
	}
	mixedCheck(t, err)
	return key
}

func mixedTemplate(name string, serial int64, now time.Time, ca bool) *x509.Certificate {
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.DNSNames = []string{name}
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	return tpl
}

func mixedCRL(t *testing.T, issuer []byte, signer any, now time.Time, revoke *big.Int, limits DERLimits) []byte {
	t.Helper()
	list := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Minute),
	}
	if revoke != nil {
		list.Number = big.NewInt(2)
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber:   revoke,
			RevocationTime: now.Add(-time.Minute),
		}}
	}
	var raw []byte
	var err error
	switch key := signer.(type) {
	case *PrivateKey:
		cert, e := ParseCompositeIssuer(issuer, limits)
		mixedCheck(t, e)
		raw, err = CreateRevocationListFromIssuer(list, cert, key, limits)
	case *slhdsa.PrivateKey:
		raw, err = CreateSLHRevocationListFromIssuer(list, issuer, key, limits)
	case crypto.Signer:
		cert, e := ParseMixedCertificate(issuer, limits)
		mixedCheck(t, e)
		raw, err = x509.CreateRevocationList(rand.Reader, list, cert, key)
	default:
		t.Fatal("unexpected signer")
	}
	mixedCheck(t, err)
	return raw
}

// Alternate the issuer family at every link. Each CRL must use the CA's
// subject key, even when the outer signature belongs to the other family.
func TestMixedSigningChains(t *testing.T) {
	for _, kind := range []string{"Ed25519", "RSA", "ECDSA", "ML-DSA", "SLH-DSA", "HashSLH-DSA"} {
		for _, compositeRoot := range []bool{true, false} {
			name := kind + "/composite-root"
			if !compositeRoot {
				name = kind + "/composite-intermediate"
			}
			t.Run(name, func(t *testing.T) {
				now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
				limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
				options := ChainOptions{
					Time:            now,
					Purpose:         x509.ExtKeyUsageServerAuth,
					DERLimits:       limits,
					MaxCertificates: 3,
					MaxCRLs:         2,
					MaxNameWork:     10000,
					MaxPolicyWork:   10000,
				}
				cmp, err := Generate(MLDSA44Ed25519)
				mixedCheck(t, err)
				defer cmp.Destroy()
				public, err := cmp.PublicKey()
				mixedCheck(t, err)
				single := mixedKey(t, kind)
				rootTpl := mixedTemplate("Root", 1, now, true)
				caTpl := mixedTemplate("Issuing CA", 2, now, true)
				leafTpl := mixedTemplate("example.invalid", 3, now, false)
				leafTpl.SerialNumber.Lsh(leafTpl.SerialNumber, 120)
				var root, ca, leaf []byte
				var rootKey, caKey any
				var leafKey crypto.PublicKey
				claims := make([]int, 0, 2)
				before := func(upper int) error {
					claims = append(claims, upper)
					return nil
				}
				if compositeRoot {
					rootKey, caKey = cmp, single
					root, err = CreateCertificate(rootTpl, nil, public, cmp, limits)
					mixedCheck(t, err)
					ca, err = CreateMixedCertificateWithPreSign(caTpl, root, single.Public(), cmp, limits, before)
					mixedCheck(t, err)
					subject, e := Generate(MLDSA65P256)
					mixedCheck(t, e)
					defer subject.Destroy()
					subjectKey, e := subject.PublicKey()
					mixedCheck(t, e)
					leafKey = subjectKey
					if kind == "RSA" {
						leafTpl.SignatureAlgorithm = x509.SHA256WithRSAPSS
					}
					leaf, err = CreateCompositeSubjectCertificateWithPreSign(leafTpl, ca, subjectKey, single, limits, before)
					mixedCheck(t, err)
					cert, e := ParseCompositeSubject(leaf, limits)
					mixedCheck(t, e)
					metadata, e := cert.Metadata()
					mixedCheck(t, e)
					if cert.Profile() != 0 || cert.SubjectPublicKey().Profile() != MLDSA65P256 ||
						!bytes.Equal(cert.SubjectDER(), metadata.RawSubject) || !bytes.Equal(cert.RawDER(), leaf) {
						t.Fatal("mixed composite subject projection")
					}
					if _, e := ParseCompositeIssuer(leaf, limits); e == nil {
						t.Fatal("accepted leaf as issuer")
					}
				} else {
					rootKey, caKey = single, cmp
					if _, ok := single.(*slhdsa.PrivateKey); ok {
						root, err = CreateSLHCertificateFromIssuer(rootTpl, nil, single.Public(), single, limits)
					} else {
						root, err = x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, single.Public(), single)
					}
					mixedCheck(t, err)
					ca, err = CreateCompositeSubjectCertificateWithPreSign(caTpl, root, public, single, limits, before)
					mixedCheck(t, err)
					leafKey = mixedKey(t, kind).Public()
					leaf, err = CreateMixedCertificateWithPreSign(leafTpl, ca, leafKey, cmp, limits, before)
					mixedCheck(t, err)
					p, e := CertificateSignatureProfile(leaf, limits)
					mixedCheck(t, e)
					if p != cmp.Profile() {
						t.Fatal("wrong outer signature profile")
					}
				}
				if len(claims) != 2 || claims[0] < len(ca) || claims[1] < len(leaf) ||
					claims[0] > limits.MaxBytes || claims[1] > limits.MaxBytes {
					t.Fatal("incorrect pre-sign bounds")
				}
				mixedCheck(t, ValidateMixedTrustAnchor(root, now, limits))
				if ValidateMixedTrustAnchor(ca, now, limits) == nil || ValidateMixedTrustAnchor(root, rootTpl.NotAfter.Add(time.Second), limits) == nil {
					t.Fatal("accepted intermediate or expired anchor")
				}
				_, err = VerifyMixedIssuerChain(root, [][]byte{ca}, options)
				mixedCheck(t, err)
				path := [][]byte{ca, leaf}
				first := mixedCRL(t, root, rootKey, now, nil, limits)
				second := mixedCRL(t, ca, caKey, now, nil, limits)
				verified, err := VerifyMixedChain(root, path, [][]byte{first, second}, options)
				mixedCheck(t, err)
				want, e := mixedSigningSPKI(leafKey, limits)
				mixedCheck(t, e)
				if len(verified) != 3 || !bytes.Equal(verified[2].Raw, leaf) ||
					!bytes.Equal(verified[2].RawSubjectPublicKeyInfo, want) ||
					verified[2].SerialNumber.Cmp(leafTpl.SerialNumber) != 0 {
					t.Fatal("wrong verified leaf")
				}
				proofs := []RevocationSet{
					{Proofs: []RevocationProof{DirectCRLProof{CompleteDER: first}}},
					{Proofs: []RevocationProof{DirectCRLProof{CompleteDER: second}}},
				}
				_, err = VerifyMixedChainWithRevocation(root, path, proofs, options)
				mixedCheck(t, err)
				_, err = VerifyMixedChainWithLeafCRL(root, path, second, options)
				mixedCheck(t, err)
				revoked := mixedCRL(t, ca, caKey, now, leafTpl.SerialNumber, limits)
				if _, e := VerifyMixedChain(root, path, [][]byte{first, revoked}, options); e == nil {
					t.Fatal("accepted revoked leaf")
				}
				if _, e := VerifyMixedChain(root, path, [][]byte{second, first}, options); e == nil {
					t.Fatal("accepted swapped CRLs")
				}
				if CheckMixedIssuer(leaf, root, limits) == nil {
					t.Fatal("accepted wrong issuer")
				}
				bad := bytes.Clone(leaf)
				bad[len(bad)-1] ^= 1
				if _, e := VerifyMixedChainWithoutRevocation(root, [][]byte{ca, bad}, options); e == nil {
					t.Fatal("accepted damaged signature")
				}
				options.Purpose = x509.ExtKeyUsageAny
				_, err = VerifyMixedChainForRenewalWithoutRevocation(root, path, options)
				mixedCheck(t, err)
			})
		}
	}
}

func TestMixedPreSignFailure(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	cmp, err := Generate(MLDSA44Ed25519)
	mixedCheck(t, err)
	defer cmp.Destroy()
	pub, err := cmp.PublicKey()
	mixedCheck(t, err)
	single := mixedKey(t, "Ed25519")
	rootTpl := mixedTemplate("Root", 1, now, true)
	leafTpl := mixedTemplate("example.invalid", 2, now, false)
	root, err := CreateCertificate(rootTpl, nil, pub, cmp, limits)
	mixedCheck(t, err)
	classic, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, single.Public(), single)
	mixedCheck(t, err)
	calls := 0
	refusal := errors.New("reservation rejected")
	deny := func(int) error {
		calls++
		return refusal
	}
	raw, err := CreateMixedCertificateWithPreSign(leafTpl, root, single.Public(), cmp, limits, deny)
	if raw != nil || !errors.Is(err, refusal) || calls != 1 {
		t.Fatal("ignored composite reservation refusal")
	}
	raw, err = CreateCompositeSubjectCertificateWithPreSign(leafTpl, classic, pub, single, limits, deny)
	if raw != nil || !errors.Is(err, refusal) || calls != 2 {
		t.Fatal("ignored conventional reservation refusal")
	}
	for _, key := range []crypto.PublicKey{nil, pub.pq, pub.traditional, pub, (*ecdsa.PublicKey)(nil), &ecdsa.PublicKey{Curve: elliptic.P256()}, &rsa.PublicKey{}, ed25519.PublicKey{1}} {
		if _, e := CreateMixedCertificateWithPreSign(leafTpl, root, key, cmp, limits, deny); e == nil {
			t.Fatal("accepted malformed key")
		}
	}
	leafTpl.KeyUsage = x509.KeyUsageCertSign
	if _, e := CreateMixedCertificateWithPreSign(leafTpl, root, single.Public(), cmp, limits, deny); e == nil {
		t.Fatal("accepted CA usage in leaf")
	}
	leafTpl.KeyUsage = x509.KeyUsageDigitalSignature
	if _, e := CreateCompositeSubjectCertificateWithPreSign(leafTpl, classic, pub, mixedKey(t, "Ed25519"), limits, deny); e == nil {
		t.Fatal("accepted wrong signer")
	}
	if calls != 2 {
		t.Fatal("reserved before input validation")
	}
}

// A conventional public key must not route an invalid RFC 10073 signature
// through Go's conventional issuer path. Keep the surrounding v3 DER and
// SPKI structurally valid in each negative test.
func TestMixedMalformedCompositeSignature(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	signer, err := Generate(MLDSA44Ed25519)
	mixedCheck(t, err)
	defer signer.Destroy()
	public, err := signer.PublicKey()
	mixedCheck(t, err)
	root, err := CreateCertificate(mixedTemplate("Root", 1, now, true), nil, public, signer, limits)
	mixedCheck(t, err)
	classic := mixedKey(t, "Ed25519")
	issued, err := CreateMixedCertificate(mixedTemplate("example.invalid", 2, now, false), root, classic.Public(), signer, limits)
	mixedCheck(t, err)
	envelope, err := splitSequence(issued)
	mixedCheck(t, err)
	signature, err := parseAlignedBits(envelope[2])
	mixedCheck(t, err)
	truncated, err := sequence(envelope[0].full, envelope[1].full, bitString(signature[:len(signature)-1]))
	mixedCheck(t, err)
	algorithm, err := splitSequence(envelope[1].full)
	mixedCheck(t, err)
	withNull, err := sequence(algorithm[0].full, []byte{5, 0})
	mixedCheck(t, err)
	tbs, err := splitSequence(envelope[0].full)
	mixedCheck(t, err)
	parts := make([][]byte, len(tbs))
	for i, field := range tbs {
		parts[i] = field.full
	}
	parts[2] = withNull
	replaced, err := sequence(parts...)
	mixedCheck(t, err)
	invalidParameters, err := sequence(replaced, withNull, envelope[2].full)
	mixedCheck(t, err)
	for _, damaged := range [][]byte{truncated, invalidParameters} {
		outer, e := x509.ParseCertificate(damaged)
		mixedCheck(t, e)
		if outer.PublicKeyAlgorithm != x509.Ed25519 {
			t.Fatal("test no longer has a conventional SPKI")
		}
		if _, e := ParseMixedCertificate(damaged, limits); e == nil {
			t.Fatal("accepted malformed composite signature")
		}
		if _, e := CertificateSignatureProfile(damaged, limits); e == nil {
			t.Fatal("classified malformed composite signature")
		}
		if CheckMixedIssuer(damaged, root, limits) == nil {
			t.Fatal("verified malformed composite signature")
		}
	}
}
