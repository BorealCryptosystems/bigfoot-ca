// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

var continuityExternalLimits = composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}

type continuityExternalIssuer struct {
	transitionIssuer
	intermediates [][]byte
	key           crypto.Signer
	parentKey     crypto.Signer
}

func continuityExternalKey(t *testing.T, profile string) crypto.Signer {
	t.Helper()
	if profile != "SLH-DSA-SHA2-128f" {
		return transitionKey(t, profile == "ML-DSA-65")
	}
	p, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	key, err := slhdsa.GenerateKey(rand.Reader, p)
	require.NoError(t, err)
	return key
}

func continuityExternalCertificate(t *testing.T, name string, serial int64, subject crypto.Signer, parent *x509.Certificate, signer crypto.Signer, depth int) *x509.Certificate {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
		MaxPathLen: depth, MaxPathLenZero: depth == 0,
	}
	var raw []byte
	var err error
	if _, ok := signer.Public().(*slhdsa.PublicKey); ok {
		var issuerDER []byte
		if parent != nil {
			issuerDER = parent.Raw
		}
		raw, err = composite.CreateSLHCertificateFromIssuer(template, issuerDER, subject.Public(), signer, continuityExternalLimits)
	} else if slh, ok := subject.Public().(*slhdsa.PublicKey); ok {
		raw, err = composite.CreateSLHSubjectCertificateFromIssuer(template, parent.Raw, slh, signer, continuityExternalLimits)
	} else {
		if parent == nil {
			parent = template
		}
		raw, err = x509.CreateCertificate(rand.Reader, template, parent, subject.Public(), signer)
	}
	require.NoError(t, err)
	certificate, err := composite.ParseMixedCertificate(raw, continuityExternalLimits)
	require.NoError(t, err)
	return certificate
}

// Parent keys are confined to fixture creation. Only the encrypted issuer key
// enters the actual runtime catalogue, including the indirect hierarchy.
func newContinuityExternalIssuer(t *testing.T, profile, name, address string, indirect bool) continuityExternalIssuer {
	t.Helper()
	rootKey := continuityExternalKey(t, profile)
	root := continuityExternalCertificate(t, name+" root", 1, rootKey, nil, rootKey, 2)
	parent, parentKey := root, rootKey
	var ancestors [][]byte
	if indirect {
		parentKey = continuityExternalKey(t, profile)
		parent = continuityExternalCertificate(t, name+" external parent", 2, parentKey, root, rootKey, 1)
		ancestors = append(ancestors, parent.Raw)
	}
	key := continuityExternalKey(t, profile)
	cert := continuityExternalCertificate(t, name+" issuer", 3, key, parent, parentKey, 0)
	now := time.Now().UTC().Truncate(time.Second)
	listTemplate := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Second), NextUpdate: now.Add(time.Hour)}
	var list []byte
	var err error
	if _, ok := parentKey.Public().(*slhdsa.PublicKey); ok {
		list, err = composite.CreateSLHRevocationListFromIssuer(listTemplate, parent.Raw, parentKey, continuityExternalLimits)
	} else {
		list, err = x509.CreateRevocationList(rand.Reader, listTemplate, parent, parentKey)
	}
	require.NoError(t, err)
	_, algorithm, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	password := []byte(rand.Text())
	t.Cleanup(func() { clear(password) })
	keyPath := filepath.Join(t.TempDir(), "issuer.pem")
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(keyPath, 0600))
	require.NoError(t, err)
	source := issuers.Local(algorithm, keyPath, password)
	return continuityExternalIssuer{
		transitionIssuer: transitionIssuer{
			parent: root, cert: cert, parentCRL: list, source: source,
			url:  "http://" + address + "/crl/" + name,
			spec: registry.IssuerSpec{Profile: algorithm, State: decision.Active, KeyRef: source.Reference()},
		},
		intermediates: ancestors,
		key:           key, parentKey: parentKey,
	}
}

// Recertification changes the parent path, not the issuer identity or key.
// The parent signer remains a fixture-only independent authority.
func (e continuityExternalIssuer) recertify(t *testing.T, parent continuityExternalIssuer, store *registry.Store) continuityExternalIssuer {
	t.Helper()
	old := e.cert
	e.parent, e.parentCRL = parent.parent, parent.parentCRL
	e.intermediates, e.parentKey = parent.intermediates, parent.parentKey
	issuer := parent.parent
	if len(parent.intermediates) != 0 {
		var err error
		issuer, err = composite.ParseMixedCertificate(parent.intermediates[len(parent.intermediates)-1], continuityExternalLimits)
		require.NoError(t, err)
	}
	e.cert = continuityExternalCertificate(t, old.Subject.CommonName, 4, e.key, issuer, e.parentKey, 0)
	require.Equal(t, old.RawSubjectPublicKeyInfo, e.cert.RawSubjectPublicKeyInfo)
	require.Equal(t, old.RawSubject, e.cert.RawSubject)
	require.NotEqual(t, old.Raw, e.cert.Raw)
	pin := sha256.Sum256(e.parent.Raw)
	chain := append(append([][]byte{}, e.intermediates...), e.cert.Raw)
	path, err := store.RegisterPath(e.spec.Path.Generation, e.source.Reference(), pin, chain, time.Now())
	require.NoError(t, err)
	require.NoError(t, store.RecordParent(path, e.parentCRL, time.Now(), 3600))
	require.Equal(t, e.spec.Path.Generation, path.Generation)
	e.spec.Path = path
	return e
}

func (e *continuityExternalIssuer) registerExternal(t *testing.T, store *registry.Store) {
	t.Helper()
	pin := sha256.Sum256(e.parent.Raw)
	require.NoError(t, store.PinAnchor(e.parent.Raw, pin, time.Now()))
	chain := append(append([][]byte{}, e.intermediates...), e.cert.Raw)
	path, err := store.RegisterPath(uuid.New(), e.source.Reference(), pin, chain, time.Now())
	require.NoError(t, err)
	require.NoError(t, store.RecordParent(path, e.parentCRL, time.Now(), 3600))
	scope, err := store.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: e.url})
	require.NoError(t, err)
	e.spec.Path, e.spec.CRLScope, e.spec.MaxAgeSeconds = path, scope, 3600
}

func continuityExternalPEM(t *testing.T, directory, name, kind string, values ...[]byte) {
	t.Helper()
	var encoded []byte
	for _, raw := range values {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw})...)
	}
	require.NoError(t, os.WriteFile(filepath.Join(directory, name), encoded, 0600))
}

func (c transitionClient) issueContinuityExternal(t *testing.T, key crypto.Signer, generation uuid.UUID, want int) observedLeaf {
	t.Helper()
	request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}}
	var raw []byte
	var err error
	if slhKey, ok := key.(*slhdsa.PrivateKey); ok {
		raw, err = composite.CreateSLHCertificateRequest(request, slhKey, continuityExternalLimits)
	} else {
		raw, err = x509.CreateCertificateRequest(rand.Reader, request, key)
	}
	require.NoError(t, err)
	hash := sha256.Sum256(raw)
	claims := map[string]any{"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(hash[:])}}
	body := map[string]any{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw}))}
	if generation != uuid.Nil {
		claims["issuerGeneration"], body["issuerGeneration"] = generation.String(), generation.String()
	}
	data := c.post(t, "sign", "localhost", claims, body, want)
	if want != http.StatusCreated {
		require.NotContains(t, string(data), "BEGIN CERTIFICATE")
		return observedLeaf{}
	}
	var result api.SignResponse
	require.NoError(t, json.Unmarshal(data, &result))
	id, err := uuid.Parse(result.IssuanceID)
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, id)
	return observedLeaf{id: id, name: "localhost", cert: result.ServerPEM.Certificate, issuer: result.CaPEM.Certificate}
}
