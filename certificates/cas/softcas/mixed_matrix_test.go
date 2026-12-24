// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package softcas

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

var mixedTestLimits = composite.DERLimits{
	MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
}

func requireMixed(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mixedSingleKey(t *testing.T, profile string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch profile {
	case "RSA-3072":
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	case "ECDSA-P256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "Ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "ML-DSA-44":
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		for _, p := range slhdsa.Profiles() {
			if p.String() == profile {
				key, err = slhdsa.GenerateKey(rand.Reader, p)
				break
			}
		}
	}
	requireMixed(t, err)
	if key == nil {
		t.Fatal("unknown signing profile")
	}
	return key
}

func mixedTemplate(n int64, isCA bool) *x509.Certificate {
	return mixedTemplateAt(n, isCA, time.Now().UTC().Truncate(time.Second))
}

func mixedTemplateAt(n int64, isCA bool, current time.Time) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(n),
		Subject:      pkix.Name{CommonName: "mixed.example"},
		NotBefore:    current.Add(-time.Minute),
		NotAfter:     current.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"mixed.example"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if isCA {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		template.Subject = pkix.Name{CommonName: "issuer"}
		template.NotAfter = current.Add(24 * time.Hour)
		template.DNSNames = nil
		template.ExtKeyUsage = nil
	}
	return template
}

func mixedTestIssuer(t *testing.T, name string) (*SoftCAS, []byte) {
	t.Helper()
	return mixedTestIssuerAt(t, name, time.Now().UTC().Truncate(time.Second))
}

func mixedTestIssuerAt(t *testing.T, name string, current time.Time) (*SoftCAS, []byte) {
	t.Helper()
	limits := mixedTestLimits
	ca := mixedTemplateAt(1, true, current)
	var opts apiv1.Options
	var der []byte
	if profile, err := composite.ProfileFromName(name); err == nil {
		path := filepath.Join(t.TempDir(), "key.pem")
		password := []byte(rand.Text())
		defer clear(password)
		spki, err := localkey.CreateEncrypted(path, profile, password)
		requireMixed(t, err)
		signer, err := localkey.OpenEncrypted(path, profile, spki, password)
		requireMixed(t, err)
		der, err = signer.CreateCertificate(ca, nil, signer.PublicKey(), limits)
		requireMixed(t, err)
		cert, err := apiv1.ParseCompositeCertificate(der, profile, limits)
		requireMixed(t, err)
		opts = apiv1.Options{
			CompositeCertificateChain: []apiv1.X509Certificate{cert}, CompositeSigner: signer, CompositeDERLimits: limits,
		}
	} else {
		signer := mixedSingleKey(t, name)
		if _, ok := signer.Public().(*slhdsa.PublicKey); ok {
			der, err = composite.CreateSLHCertificateFromIssuer(ca, nil, signer.Public(), signer, limits)
			requireMixed(t, err)
			cert, err := apiv1.ParseSLHCertificate(der, limits)
			requireMixed(t, err)
			opts = apiv1.Options{SLHCertificateChain: []apiv1.X509Certificate{cert}, SLHSigner: signer, SLHDERLimits: limits}
		} else {
			der, err = x509.CreateCertificate(rand.Reader, ca, ca, signer.Public(), signer)
			requireMixed(t, err)
			cert, err := x509.ParseCertificate(der)
			requireMixed(t, err)
			opts = apiv1.Options{CertificateChain: []*x509.Certificate{cert}, Signer: signer}
		}
	}
	service, err := New(context.Background(), opts)
	requireMixed(t, err)
	return service, der
}

// Generate distinct subject and CA keys even when the same profile takes
// both roles in different cases. Only verified requests are shared.
func mixedTestSubject(t *testing.T, name string) apiv1.X509Request {
	t.Helper()
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "mixed.example"},
		DNSNames: []string{"mixed.example"},
	}
	var der []byte
	var err error
	if profile, e := composite.ProfileFromName(name); e == nil {
		key, e := composite.Generate(profile)
		requireMixed(t, e)
		defer key.Destroy()
		der, err = composite.CreateCertificateRequest(template, key, mixedTestLimits)
	} else {
		signer := mixedSingleKey(t, name)
		if _, ok := signer.Public().(*slhdsa.PublicKey); ok {
			der, err = composite.CreateSLHCertificateRequest(template, signer, mixedTestLimits)
		} else {
			der, err = x509.CreateCertificateRequest(rand.Reader, template, signer)
		}
	}
	requireMixed(t, err)
	req, err := apiv1.ParseSignatureRequest(der, mixedTestLimits)
	requireMixed(t, err)
	return req
}

func mixedPathOptions() composite.ChainOptions {
	return composite.ChainOptions{
		Time: time.Now().UTC(), Purpose: x509.ExtKeyUsageServerAuth,
		DERLimits: mixedTestLimits, MaxCertificates: composite.MaxTransportCertificates,
		MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
}

// The same immutable CSR may serve several issuers. Construct it only
// when a selected leaf actually runs, including under a narrow -run filter.
type matrixRequests struct {
	mu     sync.Mutex
	byName map[string]apiv1.X509Request
}

func (m *matrixRequests) subject(t *testing.T, name string) apiv1.X509Request {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byName == nil {
		m.byName = make(map[string]apiv1.X509Request)
	}
	if request, ok := m.byName[name]; ok {
		return request
	}
	request := mixedTestSubject(t, name)
	m.byName[name] = request
	return request
}

func TestSoftCASMixedSignatureMatrix(t *testing.T) {
	inv := softwareIssuers(t)
	single, pairs := inv.singles, inv.pairs
	t.Logf("selected %d single profiles, %d pairs, %d mixed cases", len(single), len(pairs), 2*len(pairs)*len(single))
	var requests matrixRequests
	run := func(issuers, subjects []string) {
		for _, issuer := range issuers {
			t.Run(issuer, func(t *testing.T) {
				t.Parallel()
				// The request inventory is immutable. Each test owns both
				// its active issuer and unrelated anchor, keys and files.
				svc, anchor := mixedTestIssuer(t, issuer)
				_, foreign := mixedTestIssuer(t, "Ed25519")
				for i, name := range subjects {
					t.Run(name, func(t *testing.T) {
						req := &apiv1.CreateCompositeCertificateRequest{
							Template: mixedTemplate(int64(2+i), false), CSR: requests.subject(t, name),
							Lifetime: time.Hour, Limits: mixedTestLimits,
						}
						response, err := svc.CreateCompositeCertificate(req)
						requireMixed(t, err)
						if len(response.CertificateChain) != 1 || !bytes.Equal(response.CertificateChain[0].RawDER(), anchor) {
							t.Fatal("issuer DER mismatch")
						}
						leaf, err := response.Certificate.Mixed()
						requireMixed(t, err)
						subject, err := req.CSR.SignatureProjection()
						requireMixed(t, err)
						if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, subject.RawSubjectPublicKeyInfo) ||
							leaf.SerialNumber.Cmp(req.Template.SerialNumber) != 0 || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
							t.Fatal("issued leaf binding differs")
						}
						if _, err := response.Certificate.Composite(); err == nil {
							t.Fatal("mixed leaf reinterpreted as composite")
						}
						if _, err := response.Certificate.Classic(); err == nil {
							t.Fatal("mixed leaf reinterpreted as classic")
						}
						path := [][]byte{leaf.Raw}
						options := mixedPathOptions()
						if _, err := composite.VerifyMixedChainWithoutRevocation(anchor, path, options); err != nil {
							t.Fatal(err)
						}
						if _, err := composite.VerifyMixedChainWithoutRevocation(foreign, path, options); err == nil {
							t.Fatal("foreign anchor accepted")
						}
						leaf.Raw[len(leaf.Raw)-1] ^= 1
						if composite.CheckMixedIssuer(leaf.Raw, anchor, mixedTestLimits) == nil {
							t.Fatal("altered signature accepted")
						}
						if bytes.Equal(response.Certificate.RawDER(), leaf.Raw) {
							t.Fatal("caller modified retained DER")
						}
					})
				}
			})
		}
	}
	run(pairs, single)
	run(single, pairs)
}
