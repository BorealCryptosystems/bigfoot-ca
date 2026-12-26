// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func inventoryCA(t *testing.T, key *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, serial int64, at time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Inventory issuer"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour)}
	if parent == nil {
		tmpl.Subject.CommonName = "Inventory root " + big.NewInt(serial).String()
		parent = tmpl
		signer = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestInventoryCommandPopulatedRecertification(t *testing.T) {
	dir, cfgPath, cfg, key := inventoryCLIKeySite(t)
	at := time.Now().UTC().Truncate(time.Second)
	s, err := registry.Open(dir, cfg)
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			require.NoError(t, s.Close())
		}
	})
	oldRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	oldRoot := inventoryCA(t, oldRootKey, nil, nil, 1, at)
	original := inventoryCA(t, key, oldRoot, oldRootKey, 2, at)
	pin := sha256.Sum256(oldRoot.Raw)
	require.NoError(t, s.PinAnchor(oldRoot.Raw, pin, at))
	generation := uuid.New()
	path, err := s.RegisterPath(generation, cfg.Site.KeyPlan, pin, [][]byte{original.Raw}, at)
	require.NoError(t, err)
	scope, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: "https://inventory.example/crl"})
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&leafKey.PublicKey)
	require.NoError(t, err)
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	algDER, err := asn1.Marshal(alg)
	require.NoError(t, err)
	template := &x509.Certificate{Subject: pkix.Name{CommonName: "inventory.example"},
		AuthorityKeyId: original.SubjectKeyId, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(10 * time.Minute)}
	tbs, err := composite.MarshalUnsignedX509Template(template, original.RawSubject, spki, algDER, 2,
		composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000})
	require.NoError(t, err)
	hash := func(s string) registry.Digest { return sha256.Sum256([]byte(s)) }
	request := registry.Request{Protocol: registry.Native, Operation: registry.Issue, Intent: hash("operator intent"),
		Principal: hash("operator"), Provisioner: hash("test provisioner"), RequestHash: hash("test request"),
		TBSHash: sha256.Sum256(tbs), Profile: hash("ECDSA"), Proof: hash("verified local proof"),
		Publication: scope, Revision: cfg.Revision, Path: path, Serial: "2", SPKI: spki}
	id, err := s.Reserve(request)
	require.NoError(t, err)
	digest := sha256.Sum256(tbs)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	leaf, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}})
	require.NoError(t, err)
	require.NoError(t, s.Complete(id, leaf, at))
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root := inventoryCA(t, rootKey, nil, nil, 3, at)
	next := inventoryCA(t, key, root, rootKey, 4, at)
	nextPin := sha256.Sum256(root.Raw)
	require.NoError(t, s.PinAnchor(root.Raw, nextPin, at))
	alternative, err := s.RegisterPath(generation, cfg.Site.KeyPlan, nextPin, [][]byte{next.Raw}, at)
	require.NoError(t, err)
	parsedLeaf, err := x509.ParseCertificate(leaf)
	require.NoError(t, err)
	require.NoError(t, parsedLeaf.CheckSignatureFrom(next))
	material, err := identity.ParseSPKI(oldRoot.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	nextMaterial, err := identity.ParseSPKI(root.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	first := registry.PathObservation{Use: "service", Purpose: "tls-server", ObservedAt: at.Format(time.RFC3339),
		EvidenceSHA256: inventoryHex(hash("old chain trace")),
		TLS:            &registry.TLSObservation{Version: 0x0304, CipherSuite: 0x1302, Group: 23, PeerSignature: 0x0403},
		Certificate: &registry.CertificateObservation{Issuance: id.String(), AnchorKeySHA256: inventoryHex(material.Digest()),
			ChainSHA256: []string{inventoryHex(sha256.Sum256(leaf)), inventoryHex(sha256.Sum256(original.Raw)), inventoryHex(pin)}}}
	second := first
	second.EvidenceSHA256 = inventoryHex(hash("new chain trace"))
	second.Certificate = &registry.CertificateObservation{Issuance: id.String(), AnchorKeySHA256: inventoryHex(nextMaterial.Digest()),
		ChainSHA256: []string{inventoryHex(sha256.Sum256(leaf)), inventoryHex(sha256.Sum256(next.Raw)), inventoryHex(nextPin)}}
	third := second
	third.Use = "other-service"
	third.Purpose = "tls-client"
	observations := registry.InventoryObservations{Schema: 1, Authority: cfg.Site.Authority.String(),
		Clients: []registry.ObservedClient{{ID: "observed-client", Observations: []registry.PathObservation{first, second, third}}}}
	raw, err := json.Marshal(observations)
	require.NoError(t, err)
	obsFile := filepath.Join(t.TempDir(), "observations.json")
	require.NoError(t, os.WriteFile(obsFile, raw, 0600))
	require.NoError(t, s.Close())
	closed = true
	before := inventoryCLIHash(t, dir)
	args := []string{"--registry-dir", dir, "--registry-config", cfgPath, "--observations", obsFile,
		"--retire-key", inventoryHex(material.Digest()), "--as-of", at.Format(time.RFC3339)}
	text, err := runInventoryCLI(t, args...)
	require.NoError(t, err)
	require.Contains(t, text, "Affected key "+inventoryHex(material.Digest()))
	require.Contains(t, text, "Selected path "+inventoryHex(alternative.Chain))
	require.Contains(t, text, "Issuance "+id.String()+": issued")
	require.Contains(t, text, "CRL scope "+inventoryHex(scope))
	require.Contains(t, text, "observed-client, use service, tls-client: UNKNOWN")
	require.Contains(t, text, "Observed alternatives for service/tls-server")
	require.Contains(t, text, "observed-client, use other-service, tls-server: UNKNOWN")
	require.Contains(t, text, "observed-client, use other-service, tls-client: OBSERVED (historical)")
	require.Contains(t, text, "Retirement key "+inventoryHex(material.Digest()))
	require.Contains(t, text, "Dependent issuance "+id.String())
	require.Contains(t, text, "adapter delivery: not recorded")
	require.Contains(t, text, "no durable revocation in this snapshot")
	require.Contains(t, text, "at "+second.ObservedAt+", anchor available=true")

	rawText, err := runInventoryCLI(t, append(args, "--json")...)
	require.NoError(t, err)
	var shape map[string]any
	require.NoError(t, json.Unmarshal([]byte(rawText), &shape))
	selection, ok := shape["RetirementKeys"].([]any)
	require.True(t, ok)
	require.Equal(t, []any{inventoryHex(material.Digest())}, selection)
	dependencies, present := shape["DependentIssuances"]
	require.True(t, present)
	require.Equal(t, []any{id.String()}, dependencies)
	potential, present := shape["PotentialDependentIssuances"]
	require.True(t, present)
	require.Nil(t, potential, "selected key has no potential dependencies in this fixture")

	var report inventoryReportJSON
	require.NoError(t, json.Unmarshal([]byte(rawText), &report))
	require.Len(t, report.Inventory.Issuances, 1)
	require.Equal(t, []uuid.UUID{id}, report.DependentIssuances)
	require.Equal(t, second.ObservedAt, report.Clients[0].Alternatives[0].Evidence[0].ObservedAt)
	for _, forbidden := range []string{"Principal", "Provisioner", "RequestHash", "TBSHash", "Proof", "PrivateKey", "Password", "Token"} {
		require.NotContains(t, rawText, "\""+forbidden+"\"")
	}

	require.Equal(t, inventoryHex(alternative.Chain), report.Clients[0].Observations[1].SelectedPath.Chain)
	require.Equal(t, []string{inventoryHex(material.Digest())}, report.Clients[0].Observations[0].Affected)
	require.Equal(t, inventoryHex(scope), report.Inventory.CRLs[0].Scope)
	require.True(t, report.Clients[0].Observations[1].AnchorAvailable)
	require.Equal(t, before, inventoryCLIHash(t, dir))
}
