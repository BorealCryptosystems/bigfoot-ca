// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// Integration test with real TLS, two independently authorized client
// certificates, real bbolt stores and real ML-DSA-44 signers.
func TestWorkerAcrossMutualTLSBoundaries(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.1"
	caName := "oid/1.3.6.1.4.1.32473.1"
	pool, serverCert, guardCert, mirrorCert := TLSFixture(t)
	guardStore, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer guardStore.Close()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := mirror.Open(filepath.Join(dir, "mirror-log.db"),
		filepath.Join(dir, "mirror-state.db"), origin, caName,
		caSigner.Public(), mirrorSigner, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	limits := Limits{MaxBodyBytes: 8192, MaxConcurrent: 2}
	roles := RoleFingerprints{
		Guard:  sha256.Sum256(guardCert.Certificate[0]),
		Mirror: sha256.Sum256(mirrorCert.Certificate[0]),
	}
	guardHandler, err := NewGuardHandler(guardStore, roles, limits)
	if err != nil {
		t.Fatal(err)
	}
	mirrorHandler, err := NewMirrorHandler(replica, roles, limits)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/internal/mtc/guard/", guardHandler)
	mux.Handle("/internal/mtc/mirror/", mirrorHandler)
	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	server.StartTLS()
	defer server.Close()
	opts := ClientOptions{
		Timeout: 5 * time.Second, MaxRequestBytes: 8192, MaxResponseBytes: 8192,
	}
	newRPC := func(cert tls.Certificate) *Client {
		rpc, err := NewClient(server.URL, &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert},
		}, opts)
		if err != nil {
			t.Fatal(err)
		}
		return rpc
	}
	guardClient := GuardClient{RPC: newRPC(guardCert)}
	mirrorClient := MirrorClient{
		RPC: newRPC(mirrorCert), Origin: origin, PublicKey: mirrorSigner.Public(),
	}
	if _, err := (MirrorClient{
		RPC: newRPC(guardCert), Origin: origin, PublicKey: mirrorSigner.Public(),
	}).State(context.Background()); err == nil {
		t.Fatal("guard role accessed mirror")
	}
	if _, _, err := (GuardClient{RPC: newRPC(mirrorCert)}).Latest(context.Background()); err == nil {
		t.Fatal("mirror role accessed guard")
	}
	journal, err := ledger.Open(filepath.Join(dir, "ca-log.db"), origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	view, err := cosign.OpenView(filepath.Join(dir, "ca-view.db"),
		origin, caSigner, guardClient)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	w, err := worker.New(journal, view, guardClient, mirrorClient,
		caSigner.Public(), mirrorSigner.Public(), 2)
	if err != nil {
		t.Fatal(err)
	}
	caID := []byte{0x81, 0xfd, 0x59, 1}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, spki, caID, 1, 0, certificate.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var requestID [32]byte
	requestID[0] = 1
	if _, err := journal.Append(requestID, entry); err != nil {
		t.Fatal(err)
	}
	progressed, err := w.Step(context.Background())
	if err != nil || !progressed {
		t.Fatalf("network checkpoint: %v, %v", progressed, err)
	}
	published, err := journal.Published()
	if err != nil || published.Size != 1 {
		t.Fatalf("published: %v, %v", published, err)
	}
	reference, mirrorCheckpoint, found, err := mirrorClient.LatestSignature(context.Background())
	if err != nil || !found || reference != published {
		t.Fatalf("mirror checkpoint: %v, %v, %v", reference, found, err)
	}
	hash := merkle.LeafHash(entry)
	signature, err := mirrorClient.SignSubtree(context.Background(), reference,
		mirrorCheckpoint, 0, 1, hash, nil)
	if err != nil || cosign.Verify(mirrorSigner.Public(), signature,
		origin, 0, 1, hash) != nil {
		t.Fatalf("subtree signature over mTLS: %v", err)
	}
	if _, err := (MirrorClient{
		RPC: newRPC(guardCert), Origin: origin,
		PublicKey: mirrorSigner.Public(),
	}).SignSubtree(context.Background(), reference, mirrorCheckpoint,
		0, 1, hash, nil); err == nil {
		t.Fatal("guard role signed subtree")
	}
	firstLandmark, err := journal.AllocateLandmark(time.Now(), time.Second,
		time.Hour, certificate.EntryExpiry)
	if err != nil {
		t.Fatalf("allocate published landmark: %v", err)
	}
	reader := sha256.Sum256(guardCert.Certificate[0])
	distribution, err := NewPrivateC2SPDistributionHandler(replica,
		journal, caID, 1, [][32]byte{reader}, DistributionLimits{
			MaxResponseBytes: 64 << 10, MaxConcurrent: 2,
			MaxActiveLandmarks: 8,
		})
	if err != nil {
		t.Fatal(err)
	}
	var privateProbe c2spProbe
	readServer := httptest.NewUnstartedServer(privateProbe.observe(distribution))
	readServer.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	readServer.StartTLS()
	defer readServer.Close()
	get := func(cert tls.Certificate, path string) (int, []byte) {
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: pool,
				Certificates: []tls.Certificate{cert},
			}},
		}
		response, err := client.Get(readServer.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, data
	}
	if status, _ := get(mirrorCert, "/1/landmarks"); status != http.StatusForbidden {
		t.Fatalf("unauthorized log reader: %d", status)
	}
	var landmarkBytes int
	if status, data := get(guardCert, "/1/landmarks"); status != http.StatusOK {
		t.Fatalf("private landmarks: %d, %q", status, data)
	} else if latest, items, err := ledger.ParseActiveLandmarks(data,
		time.Now(), 64<<10, 8); err != nil || latest != 1 ||
		len(items) != 2 || items[0].Size != 1 {
		t.Fatalf("published landmarks: %d, %+v, %v", latest, items, err)
	} else {
		landmarkBytes = len(data)
	}
	var checkpointBytes int
	if status, note := get(guardCert, "/1/checkpoint"); status != http.StatusOK || len(note) == 0 {
		t.Fatalf("private checkpoint: %d", status)
	} else {
		checkpointBytes = len(note)
	}
	if status, tile := get(guardCert, "/1/tile/entries/000.p/1"); status != http.StatusOK || len(tile) == 0 {
		t.Fatalf("private entry tile: %d", status)
	}
	if status, _ := get(guardCert, "/2/landmarks"); status != http.StatusNotFound {
		t.Fatalf("other log exposed: %d", status)
	}
	liveDistribution, err := (PrivateDistribution{
		Journal: journal, View: view, Mirror: mirrorClient,
		CAID: caID, MirrorID: []byte{0x81, 0xfd, 0x59, 2},
		LogNumber: 1, CAPublic: caSigner.Public(),
		MirrorPublic: mirrorSigner.Public(), Readers: [][32]byte{reader},
		Limits: DistributionLimits{
			MaxResponseBytes: 64 << 10, MaxConcurrent: 2,
			MaxActiveLandmarks: 8,
		},
	}).Handler()
	if err != nil {
		t.Fatalf("CA-owned private distribution: %v", err)
	}
	liveServer := httptest.NewUnstartedServer(liveDistribution)
	liveServer.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	liveServer.StartTLS()
	defer liveServer.Close()
	liveClient := &http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pool,
			Certificates: []tls.Certificate{guardCert},
		}},
	}
	for _, resource := range []string{"checkpoint", "landmarks", "tile/entries/000.p/1", "tile/0/000.p/1"} {
		response, err := liveClient.Get(liveServer.URL + "/1/" + resource)
		if err != nil {
			t.Fatal(err)
		}
		data, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK || len(data) == 0 {
			t.Fatalf("CA-owned distribution %s: status=%d bytes=%d err=%v",
				resource, response.StatusCode, len(data), readErr)
		}
	}
	if response, err := (&http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pool,
			Certificates: []tls.Certificate{mirrorCert},
		}},
	}).Get(liveServer.URL + "/1/checkpoint"); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("unauthorized CA-owned distribution reader: %d", response.StatusCode)
		}
	}
	if response, err := liveClient.Get(liveServer.URL + "/1/tile/entries/000.p/2"); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("unpublished entry disclosed: %d", response.StatusCode)
		}
	}
	badMirror := mirrorClient
	badMirror.RPC = newRPC(guardCert)
	if _, _, _, err := badMirror.LatestSignature(context.Background()); err == nil {
		t.Fatal("mirror RPC accepted an unauthorized reader")
	}
	// Failure to read the live mirror must not hide an already authenticated,
	// durably published local note. This read performs no remote operation.
	if err := SignedCheckpointFixture(context.Background(), PrivateDistribution{
		Journal: journal, View: view, Mirror: badMirror,
		CAID: caID, MirrorID: []byte{0x81, 0xfd, 0x59, 2},
		LogNumber: 1, CAPublic: caSigner.Public(),
		MirrorPublic: mirrorSigner.Public(), Readers: [][32]byte{reader},
		Limits: DistributionLimits{
			MaxResponseBytes: 64 << 10, MaxConcurrent: 2,
			MaxActiveLandmarks: 8,
		},
	}); err != nil {
		t.Fatal("CA-owned distribution lost its durable published note", err)
	}
	rpc, err := NewClient(readServer.URL, &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{guardCert},
	}, ClientOptions{
		Timeout: 5 * time.Second, MaxRequestBytes: 8192,
		MaxResponseBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	distributed := DistributionClient{
		RPC: rpc, LogNumber: 1,
		MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10,
		MaxActiveLandmarks: 8, MaxTileRequests: 32,
		MaxPolicyBytes:   64 << 10,
		MaxCheckpointAge: time.Hour, MaxFutureSkew: time.Minute,
	}
	trust := certificate.Trust{
		Mode: certificate.TrustDirectKey,
		CAID: caID, MirrorID: []byte{0x81, 0xfd, 0x59, 2},
		LogNumber: 1, CAPublic: caSigner.Public(),
		MirrorPublic: mirrorSigner.Public(), Now: now,
		Purpose:    x509.ExtKeyUsageServerAuth,
		DNSName:    "example.test",
		Revocation: certificate.RevocationByPolicyNotRequired,
		Limits:     certificate.DefaultLimits(),
	}
	stateIdentity, err := certificate.TrustStateIdentity(trust)
	if err != nil {
		t.Fatal(err)
	}
	state, err := truststate.Open(filepath.Join(dir, "reader-trust.db"),
		filepath.Join(dir, "reader-anchor.db"), stateIdentity, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	initialPolicy, err := EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Bootstrap(1, sha256.Sum256(initialPolicy),
		initialPolicy, ValidateTrustPolicyForIdentity(stateIdentity, 64<<10)); err != nil {
		t.Fatal(err)
	}
	distributed.State = state
	tooSmall := distributed
	tooSmall.MaxCheckpointBytes = int64(checkpointBytes - 1)
	if _, err := tooSmall.FetchTrustedSubtree(context.Background(), 0); err == nil {
		t.Fatal("checkpoint above configured bound accepted")
	}
	tooSmall = distributed
	tooSmall.MaxLandmarkBytes = int64(landmarkBytes - 1)
	if _, err := tooSmall.FetchTrustedSubtree(context.Background(), 0); err == nil {
		t.Fatal("landmarks above configured bound accepted")
	}
	trusted, err := distributed.FetchTrustedSubtree(context.Background(), 0)
	if err != nil {
		t.Fatalf("C2SP tile-backed subtree: %v", err)
	}
	t.Run("versioned mirror trust", func(t *testing.T) {
		checkGenericMirrorPolicyDistribution(t, distributed, trust)
	})
	landmarkNumber, landmarkExpiry, err := trusted.Landmark()
	if err != nil || landmarkNumber != firstLandmark.Number ||
		landmarkExpiry.Unix() != firstLandmark.Expires {
		t.Fatalf("authenticated landmark metadata: %d, %v, %v",
			landmarkNumber, landmarkExpiry, err)
	}
	wrongNumber := trusted
	wrongNumber = MismatchedLandmarkFixture(wrongNumber)
	if _, _, err := wrongNumber.Landmark(); err == nil {
		t.Fatal("landmark metadata disagreed with verified subtree")
	}
	expiredPolicy := trusted
	expiredPolicy = ExpiredPolicyFixture(expiredPolicy, time.Now().Add(-time.Second))
	if _, _, err := expiredPolicy.Landmark(); err == nil {
		t.Fatal("landmark metadata escaped expired policy")
	}
	_, checkpointNote := get(guardCert, "/1/checkpoint")
	pastTrust := trust
	pastTrust.Now = time.Now().Add(-2 * time.Hour)
	for _, expiry := range []int64{
		time.Now().Unix(), time.Now().Add(-time.Second).Unix(),
	} {
		expiredTree, err := certificate.AuthenticateLandmarkSubtree(
			checkpointNote, pastTrust, certificate.LandmarkWindow{
				Number: firstLandmark.Number, PreviousSize: 0, Size: 1,
				Expires: expiry,
			}, merkle.Interval{Start: 0, End: 1}, hash, nil, 64<<10)
		if err != nil {
			t.Fatalf("past landmark fixture: %v", err)
		}
		expiredLandmark := trusted
		expiredLandmark = ReplacedTreeFixture(expiredLandmark, expiredTree)
		if _, _, err := expiredLandmark.Landmark(); err == nil {
			t.Fatalf("landmark at expiry %d was accepted", expiry)
		}
	}
	propertiesPEM, err := LandmarkPropertiesPEM(caID, 1,
		firstLandmark.Number)
	if err != nil {
		t.Fatal(err)
	}
	propertiesBlock, _ := pem.Decode(propertiesPEM)
	anchorID, groups, err := DecodeCertificateProperties(propertiesBlock.Bytes)
	if err != nil || trusted.VerifyProperties(anchorID, groups) != nil {
		t.Fatalf("authenticated landmark properties rejected: %v", err)
	}
	independentTrust, err := trusted.CurrentTrust()
	if err != nil {
		t.Fatal(err)
	}
	independentTrust.CAID[0] ^= 1
	if trusted.VerifyProperties(anchorID, groups) != nil {
		t.Fatal("caller mutated subtree trust handle")
	}
	wrongAnchor := append([]byte(nil), anchorID...)
	wrongAnchor[len(wrongAnchor)-1] ^= 1
	if trusted.VerifyProperties(wrongAnchor, groups) == nil {
		t.Fatal("properties for another landmark accepted")
	}
	relativeDER, err := certificate.Assemble(tbs, merkle.Proof{
		Subtree: merkle.Interval{Start: 0, End: 1},
	}, certificate.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusted.Verify(relativeDER); err != nil {
		t.Fatalf("distributed landmark validation: %v", err)
	}
	if _, err := trusted.VerifyForLifecycle(relativeDER); err != nil {
		t.Fatalf("distributed lifecycle validation: %v", err)
	}
	checkGenerationAdvance := checkGenerationPrivateDistribution(t, distributed, trust, relativeDER, &privateProbe, caSigner, mirrorSigner)
	if checkpoint, found, err := state.Checkpoint(); err != nil ||
		!found || checkpoint.Size != 1 {
		t.Fatalf("trusted checkpoint: %+v, %v, %v", checkpoint, found, err)
	}
	var laterTBS []byte
	for index := uint64(1); index <= 2; index++ {
		laterEntry, unsigned, err := certificate.BuildEntry(&x509.Certificate{
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			DNSNames:    []string{"example.test"},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, spki, caID, 1, index, certificate.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = byte(index + 1)
		if got, err := journal.Append(id, laterEntry); err != nil ||
			got != index {
			t.Fatalf("append later entry %d: %d, %v", index, got, err)
		}
		if index == 2 {
			laterTBS = unsigned
		}
	}
	if progressed, err := w.Step(context.Background()); err != nil ||
		!progressed {
		t.Fatalf("second network checkpoint: %v, %v", progressed, err)
	}
	if _, err := journal.AllocateLandmark(
		time.Unix(firstLandmark.AllocatedAt, 0).Add(time.Hour),
		time.Hour, 2*time.Hour, certificate.EntryExpiry); err != nil {
		t.Fatalf("second landmark: %v", err)
	}
	stale := distributed
	stale.MaxCheckpointAge = time.Nanosecond
	if _, err := stale.FetchTrustedSubtree(context.Background(), 2); err == nil {
		t.Fatal("stale larger checkpoint accepted")
	}
	secondSubtree, err := distributed.FetchTrustedSubtree(
		context.Background(), 2)
	if err != nil {
		t.Fatalf("tile-backed second subtree: %v", err)
	}
	secondDER, err := certificate.Assemble(laterTBS, merkle.Proof{
		Subtree: merkle.Interval{Start: 2, End: 3},
	}, certificate.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	issuedCert, err := secondSubtree.Verify(secondDER)
	if err != nil {
		t.Fatalf("second distributed relative certificate: %v", err)
	}
	checkGenerationAdvance(secondDER)
	if checkpoint, found, err := state.Checkpoint(); err != nil ||
		!found || checkpoint.Size != 3 {
		t.Fatalf("advanced trusted checkpoint: %+v, %v, %v", checkpoint, found, err)
	}
	expired := trust
	expired.Now = time.Unix(firstLandmark.Expires+1, 0)
	expiryCheck := distributed
	expiryCheck.MaxCheckpointAge = 24 * time.Hour
	if err := FetchTrustedSubtreeFixture(context.Background(), expiryCheck,
		expired, 0); err == nil {
		t.Fatal("expired first landmark replaced by a later landmark")
	}
	wrongMirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	wrongPolicy := trust
	wrongPolicy.MirrorPublic = wrongMirrorKey.Public().(*mldsa.PublicKey)
	wrongPayload, err := EncodeTrustPolicy(wrongPolicy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.ApplyAuthenticated(2, wrongPayload,
		ValidateTrustPolicyForIdentity(stateIdentity, 64<<10)); err == nil {
		t.Fatal("changed cosigner key accepted under existing trust identity")
	}
	changedPolicy := trust
	changedPolicy.DNSName = "changed.example.test"
	changedPayload, err := EncodeTrustPolicy(changedPolicy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.ApplyAuthenticated(2, changedPayload,
		ValidateTrustPolicyForIdentity(stateIdentity, 64<<10)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := trusted.Landmark(); err == nil {
		t.Fatal("old landmark handle survived authenticated policy update")
	}
	if _, err := trusted.Verify(relativeDER); err == nil {
		t.Fatal("old policy used after authenticated update")
	}
	if _, err := trusted.VerifyForLifecycle(relativeDER); err == nil {
		t.Fatal("old lifecycle proof used after authenticated update")
	}
	if _, err := secondSubtree.Verify(secondDER); err == nil {
		t.Fatal("old relative proof used after policy update")
	}
	freshSubtree, err := distributed.FetchTrustedSubtree(context.Background(), 2)
	if err != nil {
		t.Fatalf("subtree under updated policy: %v", err)
	}
	if _, err := freshSubtree.Verify(secondDER); err == nil {
		t.Fatal("old certificate name accepted under updated policy")
	}
	revokedPolicy := trust
	revokedPolicy.MaxRevokedRanges = 1
	revokedPolicy.RevokedRanges = []certificate.SerialRange{{
		Start: issuedCert.SerialNumber,
		End:   new(big.Int).Add(issuedCert.SerialNumber, big.NewInt(1)),
	}}
	revokedPayload, err := EncodeTrustPolicy(revokedPolicy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.ApplyAuthenticated(3, revokedPayload,
		ValidateTrustPolicyForIdentity(stateIdentity, 64<<10)); err != nil {
		t.Fatal(err)
	}
	revokedSubtree, err := distributed.FetchTrustedSubtree(context.Background(), 2)
	if err != nil {
		t.Fatalf("subtree under updated revocation policy: %v", err)
	}
	if _, err := revokedSubtree.Verify(secondDER); err == nil {
		t.Fatal("revoked certificate accepted under updated policy")
	}
	rootDER, root, rootPrivate := PKIXRootFixture(t, now)
	issuerName, err := certificate.IssuerName(caID)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := asn1.Marshal(struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Min       *big.Int
		Max       *big.Int
	}{
		Algorithm: struct{ OID asn1.ObjectIdentifier }{
			OID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
		},
		Min: new(big.Int).SetUint64(1 << 48),
		Max: new(big.Int).SetUint64(1<<48 + 10),
	})
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(101), RawSubject: issuerName,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		SubjectKeyId:          caID,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"example.test"},
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38},
			Critical: true, Value: capability,
		}},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate,
		root, caKey.Public(), rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	pkixPolicy := trust
	pkixPolicy.Mode = certificate.TrustPKIX
	pkixPolicy.CACertificateDER = caDER
	pkixPolicy.Roots = x509.NewCertPool()
	pkixPolicy.Roots.AddCert(root)
	pkixPolicy.MaxChainCertificates = 3
	pkixPolicy.MaxChainBytes = 256 << 10
	pkixPolicy.MaxNameWork = 10000
	pkixPolicy.MaxPolicyWork = 10000
	pkixPayload, err := EncodeTrustPolicy(pkixPolicy, [][]byte{rootDER})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.ApplyAuthenticated(4, pkixPayload,
		ValidateTrustPolicyForIdentity(stateIdentity, 64<<10)); err != nil {
		t.Fatal(err)
	}
	pkixSubtree, err := distributed.FetchTrustedSubtree(context.Background(), 2)
	if err != nil {
		t.Fatalf("subtree under PKIX policy: %v", err)
	}
	if _, err := pkixSubtree.Verify(secondDER); err != nil {
		t.Fatalf("valid PKIX-distributed certificate: %v", err)
	}
	checkGenerationPublicDistribution(t, PrivateDistribution{
		Journal: journal, View: view, Mirror: mirrorClient, CAID: caID, MirrorID: trust.MirrorID,
		LogNumber: 1, CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
		Limits: DistributionLimits{MaxResponseBytes: 1 << 20, MaxConcurrent: 2, MaxActiveLandmarks: 8},
	}, replica, caKey, secondDER, caSigner, mirrorSigner)
	wrongRootDER, wrongRoot, _ := PKIXRootFixture(t, now)
	wrongRootPolicy := pkixPolicy
	wrongRootPolicy.Roots = x509.NewCertPool()
	wrongRootPolicy.Roots.AddCert(wrongRoot)
	wrongRootPayload, err := EncodeTrustPolicy(wrongRootPolicy,
		[][]byte{wrongRootDER})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.ApplyAuthenticated(5, wrongRootPayload,
		ValidateTrustPolicyForIdentity(stateIdentity, 64<<10)); err != nil {
		t.Fatal(err)
	}
	wrongRootSubtree, err := distributed.FetchTrustedSubtree(context.Background(), 2)
	if err != nil {
		t.Fatalf("subtree under wrong-root policy: %v", err)
	}
	if _, err := wrongRootSubtree.Verify(secondDER); err == nil {
		t.Fatal("certificate accepted through unrelated PKIX root")
	}
	t.Run("generation LDP v3", func(t *testing.T) {
		checkGenerationLDP(t, PrivateDistribution{Journal: journal, View: view, Mirror: mirrorClient, CAID: caID, MirrorID: trust.MirrorID,
			LogNumber: 1, CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(), Limits: DistributionLimits{MaxResponseBytes: 1 << 20, MaxConcurrent: 2, MaxActiveLandmarks: 16}}, journal, w, trust, spki, caKey, caSigner, mirrorSigner)
	})

}
