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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type issuerContinuityFixture struct {
	directory string
	file      string
	config    registry.Config
	document  IssuerContinuityFile
	target    registry.Path
	scope     registry.Digest
	issued    uuid.UUID
	leaf      []byte
	list      []byte
}

func continuityTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func continuityTestCA(t *testing.T, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, name string, serial int64, at time.Time) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour),
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	return cert
}

func continuityTestAlgorithm() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
}

func continuityTestSign(t *testing.T, key *ecdsa.PrivateKey, tbs []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(tbs)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	raw, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, continuityTestAlgorithm(), asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	require.NoError(t, err)
	return raw
}

func continuityTestLeaf(t *testing.T, issuer *x509.Certificate, point string, serial uint64, at time.Time) ([]byte, []byte) {
	t.Helper()
	key := continuityTestKey(t)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	alg, err := asn1.Marshal(continuityTestAlgorithm())
	require.NoError(t, err)
	tbs, err := composite.MarshalUnsignedX509Template(&x509.Certificate{
		Subject: pkix.Name{CommonName: "continuity.example"}, DNSNames: []string{"continuity.example"},
		KeyUsage: x509.KeyUsageDigitalSignature, AuthorityKeyId: issuer.SubjectKeyId,
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(30 * time.Minute), CRLDistributionPoints: []string{point},
	}, issuer.RawSubject, spki, alg, serial, composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000})
	require.NoError(t, err)
	return spki, tbs
}

func continuityTestList(t *testing.T, issuer *x509.Certificate, point string, number int64, entries []x509.RevocationListEntry, at time.Time) []byte {
	t.Helper()
	type fullName struct {
		Names []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type issuingPoint struct {
		Name fullName `asn1:"optional,tag:0"`
	}
	idp, err := asn1.Marshal(issuingPoint{Name: fullName{Names: []asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte(point)}}}})
	require.NoError(t, err)
	tbs, err := composite.MarshalUnsignedIssuerCRL(&x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: at, NextUpdate: at.Add(10 * time.Minute),
		RevokedCertificateEntries: entries,
		ExtraExtensions:           []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idp}},
	}, issuer.Raw)
	require.NoError(t, err)
	return tbs
}

func newIssuerContinuityFixture(t *testing.T, engine registry.Engine, partition bool) issuerContinuityFixture {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Second)
	sourceKey, parentKey, targetKey := continuityTestKey(t), continuityTestKey(t), continuityTestKey(t)
	spki, err := x509.MarshalPKIXPublicKey(&sourceKey.PublicKey)
	require.NoError(t, err)
	directory := filepath.Join(t.TempDir(), "registry")
	site, err := registry.Begin(directory, engine, sha256.Sum256(spki), sha256.Sum256([]byte(uuid.NewString())))
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Issuing CA"}}, sourceKey)
	require.NoError(t, err)
	cfg, err := registry.Resume(directory, site, csr, func(selected registry.Site, public, challenge []byte) error {
		require.Equal(t, site, selected)
		require.Equal(t, spki, public)
		signature, err := ecdsa.SignASN1(rand.Reader, sourceKey, challenge)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(&sourceKey.PublicKey, challenge, signature) {
			return registry.ErrInvalid
		}
		return nil
	})
	require.NoError(t, err)
	store, err := registry.Open(directory, cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	parent := continuityTestCA(t, parentKey, nil, nil, "Offline parent", 1, at)
	source := continuityTestCA(t, sourceKey, parent, parentKey, "Issuing CA", 2, at)
	targetName := " issuing  ca "
	if partition {
		targetName = source.Subject.CommonName
	}
	targetCert := continuityTestCA(t, targetKey, parent, parentKey, targetName, 3, at)
	anchor := sha256.Sum256(parent.Raw)
	require.NoError(t, store.PinAnchor(parent.Raw, anchor, time.Now()))
	path, err := store.RegisterPath(uuid.New(), cfg.Site.KeyPlan, anchor, [][]byte{source.Raw}, time.Now())
	require.NoError(t, err)
	parentList, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: at, NextUpdate: at.Add(time.Hour)}, parent, parentKey)
	require.NoError(t, err)
	require.NoError(t, store.RecordParent(path, parentList, time.Now(), 0))
	point := "https://continuity.example/old.crl"
	scope, err := store.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: point})
	require.NoError(t, err)
	public, tbs := continuityTestLeaf(t, source, point, 15, at)
	reference := sha256.Sum256([]byte(uuid.NewString()))
	issued, err := store.Reserve(registry.Request{
		Protocol: registry.Native, Operation: registry.Issue, Intent: reference, Principal: reference, Provisioner: reference,
		RequestHash: reference, TBSHash: sha256.Sum256(tbs), Profile: reference, Proof: reference,
		Publication: scope, Revision: cfg.Revision, Path: path, Serial: "15", SPKI: public,
	})
	require.NoError(t, err)
	leaf := continuityTestSign(t, sourceKey, tbs)
	require.NoError(t, store.Complete(issued, leaf, time.Now()))
	require.NoError(t, store.RecordRevocation(registry.RevocationRequest{
		Authority: cfg.Site.Authority, Revision: cfg.Revision, Epoch: cfg.Epoch, Issuance: issued,
		At: at, Reason: 3, Actor: reference, Proof: reference,
	}))
	head, err := store.CRLStatus(scope)
	require.NoError(t, err)
	entries := []x509.RevocationListEntry{{SerialNumber: big.NewInt(15), RevocationTime: at, ReasonCode: 3}}
	tbs = continuityTestList(t, source, point, 1, entries, at)
	reservation := registry.CRLReservation{Scope: scope, Owner: path, Term: head.Term, Epoch: cfg.Epoch,
		Revision: cfg.Revision, Producer: uuid.New(), Number: "1", Sequence: head.Sequence, Decisions: head.Decisions, TBSHash: sha256.Sum256(tbs)}
	require.NoError(t, store.ReserveCRL(reservation))
	list := continuityTestSign(t, sourceKey, tbs)
	require.NoError(t, store.StoreCRL(reservation, list, time.Now()))
	require.NoError(t, store.ConfirmCRL(reservation, map[string][]byte{point: list}, time.Now()))
	head, err = store.CRLStatus(scope)
	require.NoError(t, err)
	req := registry.ContinuityRequest{Authority: cfg.Site.Authority, Epoch: cfg.Epoch, Revision: cfg.Revision,
		Source: path, SourceScope: scope, Target: uuid.New(), KeyRef: sha256.Sum256(targetCert.RawSubjectPublicKeyInfo),
		Anchor: anchor, Intermediates: [][]byte{targetCert.Raw}, MaxUses: 32, Mode: registry.ContinuousList, IDP: point,
		Clients: []registry.Digest{sha256.Sum256([]byte("real local X.509 revocation verifier"))}}
	trialNumber := int64(2)
	if partition {
		req.Mode, req.IDP, trialNumber, entries = registry.PartitionedLists, "https://continuity.example/new.crl", 1, nil
	}
	target, nextScope, err := store.ContinuityTarget(req)
	require.NoError(t, err)
	trialList := continuityTestSign(t, targetKey, continuityTestList(t, targetCert, req.IDP, trialNumber, entries, at))
	_, tbs = continuityTestLeaf(t, targetCert, req.IDP, 16, at)
	trialLeaf := continuityTestSign(t, targetKey, tbs)
	profile := decision.Algorithm{Name: "ECDSA", Curve: "P-256"}
	proposal := registry.Proposal{Authority: req.Authority, Epoch: req.Epoch, Expected: req.Revision,
		Policy: reference, Approval: reference, Participants: []uuid.UUID{cfg.Site.Domain},
		Spec: registry.RevisionSpec{
			Issuers: []registry.IssuerSpec{
				{Path: path, KeyRef: cfg.Site.KeyPlan, Profile: profile, State: decision.Active, CRLScope: scope},
				{Path: target, KeyRef: req.KeyRef, Profile: profile, State: decision.Prepared, CRLScope: nextScope, ContinuityFrom: path.Generation},
			},
			Bindings: []registry.IssuerBinding{{Protocol: registry.Native, Provisioner: "fixture", Allowed: []uuid.UUID{path.Generation}, Default: path.Generation}},
		}}
	candidate, err := proposal.Digest()
	require.NoError(t, err)
	proof := registry.ContinuityProof{Candidate: candidate, Operator: reference, SourceChange: head.Change, SourceUses: 1,
		PreviousWriter: reservation.Producer, Writers: []uuid.UUID{uuid.New()}, Exclusion: reference, ParentCRL: parentList, TrialLeaf: trialLeaf, TrialCRL: trialList}
	for _, probe := range []struct {
		issuer          *x509.Certificate
		leaf, good, bad []byte
		url             string
	}{
		{source, leaf, list, trialList, point},
		{targetCert, trialLeaf, trialList, list, req.IDP},
	} {
		verified, err := composite.VerifyRevocationTarget([]*x509.Certificate{{Raw: probe.leaf}, probe.issuer}, []*x509.Certificate{parent}, time.Now())
		require.NoError(t, err)
		_, err = verified.CheckPublication(probe.good, time.Now(), nil)
		require.NoError(t, err)
		_, err = verified.CheckPublication(probe.bad, time.Now(), nil)
		require.Error(t, err)
		reading := registry.ContinuityReading{Candidate: candidate, Client: req.Clients[0], URL: probe.url,
			Leaf: sha256.Sum256(probe.leaf), Accepted: sha256.Sum256(probe.good), Rejected: sha256.Sum256(probe.bad)}
		recorded, err := json.Marshal(reading)
		require.NoError(t, err)
		reading.Report = sha256.Sum256(recorded)
		proof.Readings = append(proof.Readings, reading)
	}
	f := issuerContinuityFixture{directory: directory, file: filepath.Join(t.TempDir(), "dossier.json"), config: cfg,
		document: IssuerContinuityFile{Request: req, Proposal: &proposal, Proof: &proof}, target: target, scope: nextScope, issued: issued, leaf: leaf, list: list}
	f.write(t, f.document)
	return f
}

func (f issuerContinuityFixture) write(t *testing.T, doc IssuerContinuityFile) registry.Digest {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.file, raw, 0600))
	return sha256.Sum256(raw)
}
