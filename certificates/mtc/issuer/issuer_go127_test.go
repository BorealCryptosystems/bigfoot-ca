// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type testGuard struct{ store *guard.Store }

func (g testGuard) Reserve(_ context.Context, id [32]byte, value checkpoint.Candidate,
	proof []merkle.Hash,
) (guard.Reservation, error) {
	return g.store.Reserve(id, value, proof)
}
func (g testGuard) Lookup(_ context.Context, id [32]byte) (guard.Reservation, bool, error) {
	return g.store.Lookup(id)
}
func (g testGuard) Latest(context.Context) (guard.Reservation, bool, error) {
	return g.store.Latest()
}
func (g testGuard) Confirm(_ context.Context, id [32]byte) error {
	return g.store.Confirm(id)
}

type testMirror struct {
	replica     *mirror.Replica
	corruptRoot bool
}

func TestIssuerCompleteRejectsNilContext(t *testing.T) {
	engine := &Issuer{}
	if _, err := engine.Complete(nil, [32]byte{1}, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Complete with nil context: got %v, want %v", err, ErrInvalid)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := engine.Complete(ctx, [32]byte{1}, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Complete lost cancellation: %v", err)
	}
	if _, err := engine.CompleteLandmarkRelative(ctx, [32]byte{1}, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("relative completion lost cancellation: %v", err)
	}
	if _, err := engine.StoredLandmarkRelative(nil, [32]byte{1}, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stored relative accepted nil context: %v", err)
	}
	if _, err := engine.StoredLandmarkRelative(ctx, [32]byte{1}, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("stored relative lost cancellation: %v", err)
	}
}

func (m testMirror) State(context.Context) (checkpoint.State, error) {
	return m.replica.State()
}
func (m testMirror) Apply(_ context.Context, value checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, signature cosign.Signature,
) (cosign.Signature, error) {
	return m.replica.Apply(value, records, proof, signature)
}
func (m testMirror) LatestSignature(context.Context) (checkpoint.State, cosign.Signature, bool, error) {
	state, signature, found, err := m.replica.LatestSignature()
	if m.corruptRoot && found {
		state.Root[0] ^= 1
	}
	return state, signature, found, err
}
func (m testMirror) SignSubtree(_ context.Context, reference checkpoint.State,
	signature cosign.Signature, start, end uint64, hash merkle.Hash,
	proof []merkle.Hash,
) (cosign.Signature, error) {
	return m.replica.SignSubtree(reference, signature, start, end, hash, proof)
}

func TestIssuerStandaloneAcrossPublishedCheckpoints(t *testing.T) {
	dir := t.TempDir()
	caID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1}
	mirrorID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 2, 1}
	origin, _ := certificate.LogOrigin(caID, 1)
	caName, _ := certificate.Name(caID)
	mirrorName, _ := certificate.Name(mirrorID)
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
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
	journal, err := ledger.Open(filepath.Join(dir, "journal.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "view.db"), origin,
		caSigner, testGuard{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	mirrorClient := testMirror{replica: replica}
	checkpointWorker, err := worker.New(journal, view, testGuard{guardStore},
		mirrorClient, caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
	}
	// This fixture is also exercised by a live HTTPS server, which checks
	// certificate validity against the process clock at startup.
	now := time.Now().UTC().Truncate(time.Second)
	trust := certificate.Trust{
		Mode: certificate.TrustDirectKey,
		CAID: caID, MirrorID: mirrorID, LogNumber: 1,
		CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
		Purpose:    x509.ExtKeyUsageServerAuth,
		DNSName:    "example.test",
		Revocation: certificate.RevocationByPolicyNotRequired,
		RevokedRanges: []certificate.SerialRange{{
			Start: big.NewInt(1), End: big.NewInt(2),
		}},
		MaxRevokedRanges: 1,
		Limits: certificate.Limits{
			MaxCSRBytes:         256 << 10,
			MaxCertificateBytes: 256 << 10,
			MaxProofBytes:       64 << 10,
			MaxCosignatures:     4,
			MaxExtensions:       8,
			MaxExtensionBytes:   4096,
			MaxASN1Depth:        32,
			MaxASN1Elements:     10000,
		},
	}
	const ldpOID = "1.3.6.1.4.1.68084.1.2.2.1.1"
	const ldpBaseURI = "https://ldp.example.test/1/ldp"
	issuer, err := NewWithLDP(journal, view, mirrorClient, trust,
		ldpOID, ldpBaseURI, 512)
	if err != nil {
		t.Fatal(err)
	}
	trust.RevokedRanges[0].Start.SetUint64(1 << 48)
	if issuer.trust.RevokedRanges[0].Start.Uint64() != 1 {
		t.Fatal("issuer retained a mutable caller revocation range")
	}
	trust.RevokedRanges[0].Start.SetUint64(1)
	public, leafPrivate, err := ed25519.GenerateKey(rand.Reader)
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
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var ids [3][32]byte
	for i := range ids {
		ids[i][0] = byte(i + 1)
		index, err := issuer.Submit(ids[i], template, spki)
		if err != nil || index != uint64(i) {
			t.Fatalf("submit %d: %d, %v", i, index, err)
		}
	}
	shifted := *template
	shifted.NotBefore = shifted.NotBefore.Add(time.Minute)
	shifted.NotAfter = shifted.NotAfter.Add(time.Minute)
	if index, err := issuer.Submit(ids[0], &shifted, spki); err != nil ||
		index != 0 {
		t.Fatalf("same authorized content rejected on retry: %d, %v",
			index, err)
	}
	changed := shifted
	changed.DNSNames = []string{"other.test"}
	if _, err := issuer.Submit(ids[0], &changed, spki); !errors.Is(err,
		ledger.ErrConflict) {
		t.Fatalf("changed authorized SAN accepted on retry: %v", err)
	}
	state, err := journal.State()
	if err != nil || state.Size != uint64(len(ids)) {
		t.Fatalf("conflicting retry changed log size: %d, %v", state.Size, err)
	}
	if _, err := issuer.Complete(context.Background(), ids[0], now); !errors.Is(err, ErrPending) {
		t.Fatalf("unpublished entry completed: %v", err)
	}
	progressed, err := checkpointWorker.Step(context.Background())
	if err != nil || !progressed {
		t.Fatalf("first checkpoint: %v, %v", progressed, err)
	}
	if _, err := issuer.Complete(context.Background(), ids[2], now); !errors.Is(err, ErrPending) {
		t.Fatalf("entry ahead of mirror completed: %v", err)
	}
	laggedReplica, err := mirror.Open(filepath.Join(dir, "lagged-log.db"),
		filepath.Join(dir, "lagged-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer laggedReplica.Close()
	laggedIssuer, err := New(journal, view,
		testMirror{replica: laggedReplica}, trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laggedIssuer.Complete(context.Background(), ids[0], now); !errors.Is(err, ErrPending) {
		t.Fatalf("lagged mirror allowed completion: %v", err)
	}
	divergentIssuer, err := New(journal, view,
		testMirror{replica: replica, corruptRoot: true}, trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := divergentIssuer.Complete(context.Background(), ids[0], now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("divergent mirror root allowed completion: %v", err)
	}
	if err := replica.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Complete(context.Background(), ids[0], now); err == nil || errors.Is(err, ErrPending) {
		t.Fatalf("unavailable mirror allowed completion: %v", err)
	}
	replica, err = mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	mirrorClient = testMirror{replica: replica}
	issuer, err = New(journal, view, mirrorClient, trust)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := issuer.Complete(cancelled, ids[0], now); err == nil {
		t.Fatal("cancelled completion accepted")
	}
	for _, store := range []struct {
		name  string
		close func() error
	}{
		{name: "replica", close: replica.Close},
		{name: "view", close: view.Close},
		{name: "guard", close: guardStore.Close},
		{name: "journal", close: journal.Close},
	} {
		if err := store.close(); err != nil {
			t.Fatalf("close %s before restart: %v", store.name, err)
		}
	}
	journal, err = ledger.Open(filepath.Join(dir, "journal.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	guardStore, err = guard.Open(filepath.Join(dir, "guard.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	view, err = cosign.OpenView(filepath.Join(dir, "view.db"), origin,
		caSigner, testGuard{guardStore})
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	replica, err = mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	mirrorClient = testMirror{replica: replica}
	checkpointWorker, err = worker.New(journal, view, testGuard{guardStore},
		mirrorClient, caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err = New(journal, view, mirrorClient, trust)
	if err != nil {
		t.Fatal(err)
	}
	progressed, err = checkpointWorker.Step(context.Background())
	if err != nil || !progressed {
		t.Fatalf("checkpoint after restart: %v, %v", progressed, err)
	}
	var completionGroup sync.WaitGroup
	completed := make(chan []byte, 8)
	completionErrors := make(chan error, 8)
	for attempt := 0; attempt < 8; attempt++ {
		completionGroup.Add(1)
		go func() {
			defer completionGroup.Done()
			der, err := issuer.Complete(context.Background(), ids[0], now)
			if err != nil {
				completionErrors <- err
				return
			}
			completed <- der
		}()
	}
	completionGroup.Wait()
	close(completed)
	close(completionErrors)
	for err := range completionErrors {
		t.Fatalf("concurrent completion: %v", err)
	}
	var firstDER []byte
	for der := range completed {
		if firstDER == nil {
			firstDER = der
		} else if !bytes.Equal(firstDER, der) {
			t.Fatal("concurrent completions returned different DER")
		}
	}
	if firstDER == nil {
		t.Fatal("no concurrent completion returned")
	}
	if recovered, found, err := issuer.VerifiedStoredACMECertificate(
		context.Background(), ids[0], now.Add(2*time.Hour)); err != nil || !found || !bytes.Equal(recovered, firstDER) {
		t.Fatalf("historical completed DER: found=%v err=%v", found, err)
	}
	// A published entry without a completed certificate must not acquire
	// one as a side effect of an attempted alternate revocation.
	if match, err := issuer.MatchesCompletedRelative(context.Background(), ids[1], firstDER, firstDER, now); err != nil || match {
		t.Fatalf("pending issuance accepted for revocation: %v %v", match, err)
	}
	if _, found, err := issuer.VerifiedStoredACMECertificate(
		context.Background(), ids[1], now); err != nil || found {
		t.Fatalf("uncompleted DER was recovered: found=%v err=%v", found, err)
	}
	for i := range ids {
		der, err := issuer.Complete(context.Background(), ids[i], now)
		if err != nil {
			t.Fatalf("complete %d: %v", i, err)
		}
		retried, err := issuer.Complete(context.Background(), ids[i], now)
		if err != nil || !bytes.Equal(retried, der) {
			t.Fatalf("completion retry changed DER %d: %v", i, err)
		}
		trust.Now = now
		cert, err := certificate.VerifyStandalone(der, trust)
		if err != nil || cert.SerialNumber.Uint64() != 1<<48|uint64(i) {
			t.Fatalf("independent validation %d: %v", i, err)
		}
		uris, err := ldp.ParseExtension(cert, ldpOID, 1, 512)
		if err != nil || len(uris) != 1 || uris[0] != ldpBaseURI {
			t.Fatalf("issued LDP extension %d: %v, %v", i, uris, err)
		}
		t.Logf("certificate %d: DER=%d bytes, MTC proof=%d bytes", i,
			len(der), len(cert.Signature))
		start, end, err := journal.PublicationInterval(uint64(i))
		if err != nil || i < 2 && (start != 0 || end != 2) ||
			i == 2 && (start != 2 || end != 3) {
			t.Fatalf("publication interval %d: [%d,%d), %v", i, start, end, err)
		}
	}
	defaultTrust := trust
	defaultTrust.Limits = certificate.DefaultLimits()
	defaultIssuer, err := New(journal, view, mirrorClient, defaultTrust)
	if err != nil {
		t.Fatal(err)
	}
	var defaultID [32]byte
	defaultID[0] = 4
	if index, err := defaultIssuer.Submit(defaultID, template, spki); err != nil || index != 3 {
		t.Fatalf("default limits submit: %d, %v", index, err)
	}
	if progressed, err := checkpointWorker.Step(context.Background()); err != nil || !progressed {
		t.Fatalf("default limits publication: %v, %v", progressed, err)
	}
	defaultDER, err := defaultIssuer.Complete(context.Background(), defaultID, now)
	if err != nil {
		t.Fatalf("default limits completion: %v", err)
	}
	defaultTrust.Now = now
	if form, err := certificate.ParseRepresentation(defaultDER,
		defaultTrust.Limits); err != nil ||
		form != certificate.RepresentationStandalone {
		t.Fatalf("standalone representation: %v, %v", form, err)
	}
	if _, err := certificate.VerifyStandalone(defaultDER, defaultTrust); err != nil {
		t.Fatalf("default limits validation: %v", err)
	}
	if _, err := defaultIssuer.CompleteLandmarkRelative(context.Background(),
		defaultID, now); !errors.Is(err, ErrPending) {
		t.Fatalf("relative form before landmark: %v", err)
	}
	landmarkManager, err := landmark.New(journal, time.Hour, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if progressed, err := landmarkManager.Step(now); err != nil || !progressed {
		t.Fatalf("landmark manager step: %v, %v", progressed, err)
	}
	landmark, err := journal.FirstLandmarkAfter(3)
	if err != nil || landmark.Size != 4 || landmark.Number != 1 {
		t.Fatalf("allocate landmark: %+v, %v", landmark, err)
	}
	if progressed, err := landmarkManager.Step(now.Add(time.Minute)); err != nil || progressed {
		t.Fatalf("duplicate landmark step: %v, %v", progressed, err)
	}
	relativeDER, err := defaultIssuer.CompleteLandmarkRelative(
		context.Background(), defaultID, now)
	if err != nil {
		t.Fatalf("relative completion: %v", err)
	}
	if match, err := defaultIssuer.MatchesCompletedRelative(context.Background(),
		defaultID, defaultDER, relativeDER, now); err != nil || !match {
		t.Fatalf("completed alternate not recognized: %v %v", match, err)
	}
	if match, err := defaultIssuer.MatchesCompletedRelative(context.Background(),
		defaultID, defaultDER, relativeDER, time.Unix(landmark.Expires, 0)); err != nil || match {
		t.Fatalf("expired landmark matched: %v %v", match, err)
	}
	tampered := bytes.Clone(relativeDER)
	tampered[len(tampered)-1] ^= 1
	if match, err := defaultIssuer.MatchesCompletedRelative(context.Background(),
		defaultID, defaultDER, tampered, now); err != nil || match {
		t.Fatalf("modified inclusion proof matched: %v %v", match, err)
	}
	if len(relativeDER) >= len(defaultDER) {
		t.Fatalf("relative DER %d is not smaller than standalone %d",
			len(relativeDER), len(defaultDER))
	}
	if form, err := certificate.ParseRepresentation(relativeDER,
		defaultTrust.Limits); err != nil ||
		form != certificate.RepresentationLandmarkRelative {
		t.Fatalf("relative representation: %v, %v", form, err)
	}
	note, err := replica.CheckpointNote()
	if err != nil {
		t.Fatal(err)
	}
	_, selected, err := merkle.Cover(0, landmark.Size)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := journal.RangeHash(selected.Start, selected.End)
	if err != nil {
		t.Fatal(err)
	}
	consistency, err := journal.SubtreeConsistencyProof(selected.Start,
		selected.End, landmark.Size)
	if err != nil {
		t.Fatal(err)
	}
	subtree, err := certificate.AuthenticateLandmarkSubtree(note, defaultTrust,
		certificate.LandmarkWindow{
			Number: landmark.Number, PreviousSize: 0, Size: landmark.Size, Expires: landmark.Expires,
		}, selected, hash, consistency, 64<<10)
	if err != nil {
		t.Fatalf("authenticate landmark subtree: %v", err)
	}
	if _, err := certificate.VerifyLandmarkRelative(relativeDER,
		defaultTrust, subtree); err != nil {
		t.Fatalf("relative validation: %v", err)
	}
	boundaryTrust := defaultTrust
	boundaryTrust.Now = time.Unix(landmark.Expires, 0).Add(-time.Nanosecond)
	if _, err := certificate.VerifyLandmarkRelativeForLifecycle(relativeDER,
		boundaryTrust, subtree); err != nil {
		t.Fatalf("landmark rejected before expiration: %v", err)
	}
	boundaryTrust.Now = time.Unix(landmark.Expires, 0)
	if _, err := certificate.AuthenticateLandmarkSubtree(note, boundaryTrust,
		certificate.LandmarkWindow{
			Number: landmark.Number, PreviousSize: 0, Size: landmark.Size, Expires: landmark.Expires,
		}, selected, hash, consistency, 64<<10); err == nil {
		t.Fatal("landmark authenticated at its expiration")
	}
	if _, err := certificate.VerifyLandmarkRelativeForLifecycle(relativeDER,
		boundaryTrust, subtree); err == nil {
		t.Fatal("landmark-relative certificate accepted at landmark expiration")
	}
	parsedRelative, err := x509.ParseCertificate(relativeDER)
	if err != nil {
		t.Fatal(err)
	}
	expiredTrust := defaultTrust
	expiredTrust.Now = parsedRelative.NotAfter.Add(time.Second)
	if expiredTrust.Now.Unix() >= landmark.Expires {
		t.Fatal("fixture landmark expires before the leaf expiry test")
	}
	if _, err := certificate.VerifyLandmarkRelative(relativeDER,
		expiredTrust, subtree); err == nil {
		t.Fatal("expired relative leaf accepted in ordinary validation")
	}
	if _, err := certificate.VerifyLandmarkRelativeForLifecycle(relativeDER,
		expiredTrust, subtree); err != nil {
		t.Fatalf("lifecycle validation refused only the expired leaf: %v", err)
	}
	preflightLandmarkRelativeTLS(t, relativeDER, leafPrivate, defaultTrust, subtree)
	testMTCApplicationSelection(t, defaultDER, relativeDER, leafPrivate,
		defaultTrust, subtree)
	if _, err := certificate.VerifyStandalone(relativeDER, defaultTrust); err == nil {
		t.Fatal("relative certificate passed standalone validation")
	}
	wrongNote := bytes.Clone(note)
	wrongNote[0] ^= 1
	if _, err := certificate.AuthenticateLandmarkSubtree(wrongNote,
		defaultTrust, certificate.LandmarkWindow{
			Number: landmark.Number, PreviousSize: 0, Size: landmark.Size, Expires: landmark.Expires,
		}, selected, hash, consistency, 64<<10); err == nil {
		t.Fatal("altered checkpoint accepted as landmark trust")
	}
	wrongTrust := defaultTrust
	wrongTrust.LogNumber++
	if _, err := certificate.VerifyLandmarkRelative(relativeDER, wrongTrust,
		subtree); err == nil {
		t.Fatal("trusted subtree crossed a log number")
	}
}
