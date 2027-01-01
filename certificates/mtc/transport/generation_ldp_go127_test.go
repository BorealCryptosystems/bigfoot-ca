// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// All signatures, journals, cosigners, public handlers and HTTPS connections
// are real. The caller's existing worker is reused after its prior assertions.
func checkGenerationLDP(t *testing.T, source PrivateDistribution, journal *ledger.Journal, owner *worker.Worker, trust certificate.Trust, spki []byte, caKey crypto.Signer, signers ...*cosign.Signer) {
	t.Helper()
	lag, err := NewPublicDistribution(source, time.Hour, "")
	require.NoError(t, err)
	lag.LDPEnabled = true
	require.NoError(t, lag.Promote(t.Context()))
	// Serve actual previously published bytes from a lagging HTTP cache.
	var cached atomic.Pointer[[]byte]
	var served, contacts, blocked, forbidden, behindRequests atomic.Int32
	unapproved := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forbidden.Add(1) }))
	defer unapproved.Close()
	var hold, refuseTLS atomic.Bool
	serverCanceled := make(chan struct{}, 2)
	var failedHandshakes atomic.Int32
	lagHandler := lag.Handler()
	behind := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		behindRequests.Add(1)
		if hold.Load() {
			blocked.Add(1)
			select {
			case <-r.Context().Done():
				select {
				case serverCanceled <- struct{}{}:
				default:
				}
			case <-time.After(8 * time.Second):
			}
			return
		}
		if data := cached.Load(); data != nil {
			served.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(*data)
			return
		}
		lagHandler.ServeHTTP(w, r)
	}))
	behind.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if refuseTLS.Load() {
			failedHandshakes.Add(1)
			return nil, errors.New("endpoint unavailable")
		}
		return nil, nil
	}}
	behind.StartTLS()
	defer behind.Close()
	live, err := NewPublicDistribution(source, time.Hour, "")
	require.NoError(t, err)
	live.LDPEnabled = true
	handler := live.Handler()
	var notBefore atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacts.Add(1)
		if until := notBefore.Load(); until > 0 {
			time.Sleep(time.Until(time.Unix(until, 0)))
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	retrieval := ldp.RetrievalPolicy{ExperimentalOID: "1.3.6.1.4.1.64829.9.1",
		AllowedBaseURIs: []string{behind.URL + "/1/ldp", server.URL + "/1/ldp"}, AllowedCIDRs: []string{"127.0.0.0/8"},
		TLSRootsDER: [][]byte{behind.Certificate().Raw, server.Certificate().Raw}, MaxURIBytes: 512,
		MaxResponseBytes: 1 << 20, MaxLandmarkBytes: 64 << 10, MaxActiveLandmarks: 16, MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 3,
		TimeoutSeconds: 300, MaxCheckpointAgeSeconds: 3600, MaxFutureSkewSeconds: 2}
	uris := []string{}
	for i := range 6 {
		uris = append(uris, fmt.Sprintf("%s/%d/%s", unapproved.URL, i, strings.Repeat("a", 96)))
	}
	uris = append(uris, retrieval.AllowedBaseURIs...)
	extension, err := ldp.BuildExtension(retrieval.ExperimentalOID, uris, 8, trust.Limits.MaxExtensionBytes)
	require.Greater(t, len(extension.Value), retrieval.MaxURIBytes)
	require.NoError(t, err)
	document := truststate.TrustGenerationV1{FormatVersion: 1,
		Instance: truststate.TrustInstancePin{FormatVersion: 1, AuthorityID: "ldp-network-test", CAID: source.CAID,
			CAAlgorithm: "ML-DSA-44", CAPublic: source.CAPublic.Bytes(), MerkleAlgorithm: "RFC9162-SHA256"},
		PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(), Distribution: "ldp-amendment-v3", Continuity: &truststate.ContinuityPolicy{Sources: []string{"ldp-amendment-v3"}, AllowBootstrap: true, AllowOlderCertificate: true, MaxAgeSeconds: 3600, FutureSkewSeconds: retrieval.MaxFutureSkewSeconds}, LDP: &retrieval,
		Validation: truststate.GenerationValidation{Mode: "local"}, LogRange: truststate.GenerationLogRange{First: 1, Last: 1},
		Cosigners: []truststate.GenerationCosigner{
			{ID: source.CAID, Role: "issuer", Algorithm: "ML-DSA-44", Public: source.CAPublic.Bytes(), Required: true},
			{ID: source.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Public: source.MirrorPublic.Bytes(), Required: true}},
		MinimumValid: 2, Revocation: "not-required", Mode: trust.Mode, Purpose: trust.Purpose, DNSName: trust.DNSName, Limits: trust.Limits}
	document.Limits.MaxCosignatures = 3
	_, err = ldp.BuildExtension(retrieval.ExperimentalOID, []string{uris[0], uris[0]}, 8, trust.Limits.MaxExtensionBytes)
	require.ErrorIs(t, err, ldp.ErrEncoding)
	dir := t.TempDir()
	store, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(dir, "configuration"), filepath.Join(dir, "anchor"), document.Instance, 1<<20, time.Second)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	wire, err := truststate.EncodeTrustGenerationV1(document, time.Now(), 1<<20)
	require.NoError(t, err)
	prepared, err := store.PrepareLocalGeneration(t.Context(), wire, truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(wire), Validation: document.Validation}, nil, time.Now())
	require.NoError(t, err)
	_, err = store.ApplyGeneration(t.Context(), prepared, time.Now())
	require.NoError(t, err)
	client := GenerationLDPClient{State: store.GenerationStore, LogNumber: 1, MaxPolicyBytes: 1 << 20}
	rpc, err := ldp.NewClient(retrieval)
	require.NoError(t, err)
	defer rpc.Close()
	var olderDER, olderBytes []byte
	encode := func(response ldp.ResponseV3) []byte {
		b, e := ldp.MarshalResponseV3(response, ldp.Limits{MaxResponseBytes: retrieval.MaxResponseBytes, MaxLandmarkBytes: retrieval.MaxLandmarkBytes, MaxCheckpointBytes: retrieval.MaxResponseBytes, MaxProofs: retrieval.MaxProofs, MaxHashesPerProof: retrieval.MaxHashesPerProof, MaxSignatures: retrieval.MaxSignatures})
		require.NoError(t, e)
		return b
	}
	for _, bounds := range [][2]uint64{{3, 6}, {6, 7}} {
		var tbs []byte
		now := time.Now()
		for index := bounds[0]; index < bounds[1]; index++ {
			entry, unsigned, err := certificate.BuildEntry(&x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				ExtraExtensions: []pkix.Extension{extension}}, spki, source.CAID, 1, index, trust.Limits)
			require.NoError(t, err)
			id := sha256.Sum256(append(append([]byte(nil), entry...), byte(index)))
			got, err := journal.Append(id, entry)
			require.NoError(t, err)
			require.Equal(t, index, got)
			tbs = unsigned
		}
		// The real worker publishes batches of at most two entries. Finish
		// exactly the newly appended range before allocating its landmark.
		for batch := bounds[0]; batch < bounds[1]; batch += 2 {
			progressed, err := owner.Step(t.Context())
			require.NoError(t, err)
			require.True(t, progressed)
		}
		published, err := journal.Published()
		require.NoError(t, err)
		require.Equal(t, bounds[1], published.Size)
		_, active, err := journal.ActiveLandmarks(time.Now(), 16)
		require.NoError(t, err)
		allocated := time.Unix(active[0].AllocatedAt, 0).Add(time.Hour)
		_, err = journal.AllocateLandmark(allocated, time.Hour, 2*time.Hour, certificate.EntryExpiry)
		require.NoError(t, err)
		require.NoError(t, live.Promote(t.Context()))
		left, right, err := merkle.Cover(bounds[0], bounds[1])
		require.NoError(t, err)
		interval := right
		if right.Start == right.End {
			interval = left
		}
		path, err := journal.InclusionProof(interval.Start, interval.End, bounds[1]-1)
		require.NoError(t, err)
		der, err := certificate.Assemble(tbs, merkle.Proof{Subtree: interval, Inclusion: path}, trust.Limits)
		require.NoError(t, err)
		acquired, err := client.Retrieve(t.Context(), der, nil)
		require.NoError(t, err)
		require.NotNil(t, acquired.Certificate)
		require.Equal(t, bounds[1], acquired.Distribution.Size)
		// A separate invalid application attempt on the live proof does
		// not rewind this writer's fully authenticated advance.
		_, rejected := acquired.Subtrees.VerifyRelative(t.Context(), der[:len(der)-1], time.Now())
		require.ErrorIs(t, rejected, truststate.ErrHeadAdvanced)
		for _, check := range []func(context.Context, []byte, time.Time) (*x509.Certificate, error){acquired.Subtrees.VerifyStandalone, acquired.Subtrees.VerifyRelativeForLifecycle} {
			_, e := check(t.Context(), der[:len(der)-1], time.Now())
			require.ErrorIs(t, e, truststate.ErrHeadAdvanced)
		}
		_, _, err = acquired.Subtrees.Landmark(t.Context(), time.Now())
		require.ErrorIs(t, err, truststate.ErrUnattestedLandmark)
		heads, err := store.ExportGenerationHeads(t.Context())
		require.NoError(t, err)
		require.Len(t, heads.Heads, 1)
		require.Equal(t, bounds[1], heads.Heads[0].Size)
		// Repeated acquisition keeps the exact head and uses a present empty
		// proof. The lagging real server declares 503 before the next endpoint.
		confirmed, err := client.Retrieve(t.Context(), der, nil)
		require.NoError(t, err)
		_, rejected = confirmed.Subtrees.VerifyRelative(t.Context(), der[:len(der)-1], time.Now())
		require.ErrorIs(t, rejected, certificate.ErrCertificate)
		require.NotErrorIs(t, rejected, truststate.ErrHeadAdvanced)
		query := ldp.RequestV3{Subtree: interval}
		_, err = rpc.FetchV3(t.Context(), retrieval.AllowedBaseURIs[0], query)
		require.ErrorIs(t, err, ldp.ErrServerBehind)
		response, err := rpc.FetchV3(t.Context(), retrieval.AllowedBaseURIs[1], query)
		require.NoError(t, err)
		require.NotEmpty(t, response.Window.Cuts)
		require.NoError(t, response.Window.VerifyTarget(response.Checkpoint.Size, response.Checkpoint.Root))
		require.Equal(t, right.Start != right.End, response.Companion != nil)
		view, err := store.OpenVerifier(t.Context(), 1, nil, time.Now())
		require.NoError(t, err)
		policy, err := view.CurrentPolicy(t.Context(), time.Now())
		require.NoError(t, err)
		parsed, err := certificate.ParseGenericSource(der, policy)
		require.NoError(t, err)
		// At the signed-time boundary the vote is admissible, but
		// a clock one second earlier cannot count that same quorum.
		latestSignature := uint64(0)
		for _, s := range response.Checkpoint.Signatures {
			latestSignature = max(latestSignature, s.Timestamp)
		}
		lower := time.Unix(int64(latestSignature), 0).Add(-2 * time.Second)
		freshness := ldp.Freshness{MaxAge: time.Hour, MaxFutureSkew: 2 * time.Second}
		_, err = ldp.VerifiedVotes(response.Checkpoint, policy, lower, freshness)
		require.NoError(t, err)
		_, err = ldp.VerifiedVotes(response.Checkpoint, policy, lower.Add(-time.Second), freshness)
		require.ErrorIs(t, err, ldp.ErrEncoding)
		head := &ldp.LocalHead{Size: heads.Heads[0].Size, Root: heads.Heads[0].Root}
		check := func(value ldp.ResponseV3, previous *ldp.LocalHead) error {
			_, err := ldp.AuthenticateResponseV3(value, parsed, policy, previous, time.Now(), ldp.Freshness{MaxAge: time.Hour}, 64<<10, 16)
			return err
		}
		require.NoError(t, check(response, head))
		bad := response
		bad.Window.Hashes = nil
		require.ErrorIs(t, check(bad, head), ldp.ErrEncoding)
		bad = response
		if bad.Companion != nil {
			bad.Companion = nil
			require.ErrorIs(t, check(bad, head), ldp.ErrEncoding)
		}
		foreign := *head
		foreign.Root[0] ^= 1
		require.ErrorIs(t, check(response, &foreign), ldp.ErrCheckpointDivergence)
		bad = response
		bad.Checkpoint.Root[0] ^= 1
		require.ErrorIs(t, check(bad, head), ldp.ErrEncoding)
		require.False(t, errors.Is(check(bad, head), ldp.ErrCheckpointDivergence), "unverified signature produced a divergence alarm")
		require.NoError(t, acquired.Subtrees.Current(t.Context(), time.Now()))
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = client.Retrieve(cancelled, der, nil)
		require.ErrorIs(t, err, context.Canceled)
		// A response with a different unsigned root cannot poison the next
		// authenticated opinion or trigger a durable fork alarm.
		invalid := encode(bad)
		fallback := func(t *testing.T, data []byte, c GenerationLDPClient) {
			t.Helper()
			one, two := served.Load(), contacts.Load()
			cached.Store(&data)
			good, e := c.Retrieve(t.Context(), der, nil)
			require.NoError(t, e)
			require.NotNil(t, good.Certificate)
			require.Equal(t, one+1, served.Load())
			require.Equal(t, two+1, contacts.Load())
			require.Zero(t, forbidden.Load())
		}
		fallback(t, invalid, client)
		broken := response
		broken.Certificate.SourceRoot[0] ^= 1
		corrupt := encode(broken)
		fallback(t, corrupt, client)
		fallback(t, corrupt[:len(corrupt)/2], client)
		if bounds[1] == 7 {
			t.Run("evidence-budget", func(t *testing.T) {
				wide := response
				extra := response.Checkpoint.Signatures[0]
				extra.ID = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
				wide.Checkpoint.Signatures = append(append([]ldp.TimedCosignature{}, response.Checkpoint.Signatures...), extra)
				origin, e := certificate.LogOrigin(source.CAID, 1)
				require.NoError(t, e)
				wide.Snapshot = ldp.SnapshotID(origin, wide)
				require.NotZero(t, wide.Snapshot)
				observation, e := ldp.AuthenticateResponseV3(wide, parsed, policy, nil, time.Now(), ldp.Freshness{MaxAge: time.Hour}, 64<<10, 16)
				require.NoError(t, e)
				small := client
				instance, _ := view.CapturedHead()
				snapshot, e := view.Snapshot(t.Context(), time.Now())
				require.NoError(t, e)
				size := func(candidate ldp.ResponseV3) int {
					data, err := GenerationLDPEvidenceForTest(candidate, nil, observation, policy, instance, snapshot.Version, snapshot.Digest, client.MaxPolicyBytes)
					require.NoError(t, err)
					return len(data)
				}
				normal, extraVote := size(response), size(wide)
				require.Greater(t, extraVote, normal+1)
				small.MaxPolicyBytes = normal + (extraVote-normal)/2
				require.GreaterOrEqual(t, small.MaxPolicyBytes, len(wire))
				fallback(t, encode(wide), small)
			})
		}
		cached.Store(nil)
		previousFailures := failedHandshakes.Load()
		preFirst, preSecond := behindRequests.Load(), contacts.Load()
		refuseTLS.Store(true)
		second, e := client.Retrieve(t.Context(), der, nil)
		refuseTLS.Store(false)
		require.NoError(t, e)
		require.NotNil(t, second.Certificate)
		require.Equal(t, previousFailures+1, failedHandshakes.Load())
		require.Equal(t, preFirst, behindRequests.Load())
		require.Equal(t, preSecond+1, contacts.Load())
		if olderBytes == nil {
			olderBytes, olderDER = encode(response), der
		} else {
			// Use an independent, CRL-protected reader with older use disabled.
			dir2 := t.TempDir()
			current, err := truststate.OpenGenerationFilesForBootstrap(t.Context(), filepath.Join(dir2, "state"), filepath.Join(dir2, "anchor"), document.Instance, 1<<20, time.Second)
			require.NoError(t, err)
			defer current.Close()
			strict := document
			short := retrieval
			short.TimeoutSeconds = 1
			strict.LDP = &short
			strict.Revocation = "crl"
			strict.MaxCRLBytes, strict.MaxCRLEntries = 1<<20, 10
			continuity := *document.Continuity
			continuity.AllowOlderCertificate = false
			strict.Continuity = &continuity
			encoded, e := truststate.EncodeTrustGenerationV1(strict, time.Now(), 1<<20)
			require.NoError(t, e)
			prepared, e := current.PrepareLocalGeneration(t.Context(), encoded, truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(encoded), Validation: strict.Validation}, nil, time.Now())
			require.NoError(t, e)
			_, e = current.ApplyGeneration(t.Context(), prepared, time.Now())
			require.NoError(t, e)
			strictClient := client
			strictClient.State = current.GenerationStore
			issuerName, e := certificate.IssuerName(source.CAID)
			require.NoError(t, e)
			issuer := &x509.Certificate{RawSubject: issuerName, SubjectKeyId: source.CAID, KeyUsage: x509.KeyUsageCRLSign}
			crl, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, issuer, caKey)
			require.NoError(t, e)
			_, e = strictClient.Retrieve(t.Context(), der, nil)
			require.ErrorIs(t, e, truststate.ErrLimit)
			_, e = strictClient.Retrieve(t.Context(), der, crl)
			require.NoError(t, e)
			strictClient.OlderProof = &response.Window
			cached.Store(&olderBytes)
			latest, e := strictClient.Retrieve(t.Context(), olderDER, crl)
			require.NoError(t, e)
			require.NotNil(t, latest.Subtrees)
			withoutProof, err := client.Retrieve(t.Context(), olderDER, nil)
			require.NoError(t, err)
			require.NotNil(t, withoutProof.Subtrees)
			withProof := client
			withProof.OlderProof = &response.Window
			result, err := withProof.Retrieve(t.Context(), olderDER, nil)
			require.NoError(t, err)
			require.Nil(t, result.Subtrees)
			require.NotNil(t, result.Certificate)
			require.Equal(t, uint64(6), result.Distribution.Size)
			same, err := store.ExportGenerationHeads(t.Context())
			require.NoError(t, err)
			require.Equal(t, heads, same)
			cached.Store(nil)
			blockedCall := func(t *testing.T, c GenerationLDPClient, deadline time.Duration, callerFirst bool) {
				hold.Store(true)
				defer hold.Store(false)
				timeout, stop := context.WithTimeout(t.Context(), deadline)
				defer stop()
				before, other := blocked.Load(), contacts.Load()
				var supplied []byte
				if !callerFirst {
					supplied = crl
				}
				_, e := c.Retrieve(timeout, der, supplied)
				if callerFirst {
					require.ErrorIs(t, timeout.Err(), context.DeadlineExceeded)
				} else {
					require.NoError(t, timeout.Err())
				}
				require.ErrorIs(t, e, context.DeadlineExceeded)
				require.Equal(t, before+1, blocked.Load())
				require.Equal(t, other, contacts.Load())
				select {
				case <-serverCanceled:
				case <-time.After(3 * time.Second):
					t.Fatal("peer did not observe cancellation")
				}
			}
			t.Run("policy-deadline", func(t *testing.T) { blockedCall(t, strictClient, 10*time.Second, false) })
			t.Run("caller-deadline", func(t *testing.T) { blockedCall(t, client, time.Second, true) })
			t.Run("duplicate", func(t *testing.T) {
				before, other := behindRequests.Load(), contacts.Load()
				malformed := bytes.Replace(der, []byte(uris[1]), []byte(uris[0]), 1)
				require.NotEqual(t, der, malformed)
				src, err := certificate.ParseGenericSource(malformed, policy)
				require.NoError(t, err)
				_, err = ldp.ParseExtension(src.Leaf, retrieval.ExperimentalOID, 8, trust.Limits.MaxExtensionBytes)
				require.ErrorIs(t, err, ldp.ErrEncoding)
				res, err := client.Retrieve(t.Context(), malformed, nil)
				require.ErrorIs(t, err, ldp.ErrEncoding)
				require.Zero(t, res)
				require.Equal(t, before, behindRequests.Load())
				require.Equal(t, other, contacts.Load())
				require.Zero(t, forbidden.Load())
			})
			t.Run("skew", func(t *testing.T) {
				defer cached.Store(nil)
				origin, e := certificate.LogOrigin(source.CAID, 1)
				require.NoError(t, e)
				for _, delta := range []uint64{0, 1} {
					for attempt := 0; ; attempt++ {
						require.Less(t, attempt, 4, "no exchange completed within a single epoch")
						// Start at a second boundary. Sign fresh real votes and
						// assert the exact epoch at both ends of this exchange.
						time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
						epoch := time.Now().Unix()
						signed := response
						signed.Checkpoint.Signatures = append([]ldp.TimedCosignature(nil), response.Checkpoint.Signatures...)
						for i, sig := range signed.Checkpoint.Signatures {
							name, e := certificate.Name(sig.ID)
							require.NoError(t, e)
							ts := uint64(epoch) + uint64(retrieval.MaxFutureSkewSeconds) + delta
							for _, signer := range signers {
								if signer.PublicName() == name {
									s, e := signer.Sign(origin, ts, 0, signed.Checkpoint.Size, signed.Checkpoint.Root)
									require.NoError(t, e)
									signed.Checkpoint.Signatures[i].Timestamp = ts
									signed.Checkpoint.Signatures[i].Signature = s.Bytes
								}
							}
							require.Equal(t, ts, signed.Checkpoint.Signatures[i].Timestamp)
						}
						signed.Snapshot = ldp.SnapshotID(origin, signed)
						body := encode(signed)
						cached.Store(&body)
						first, second := served.Load(), contacts.Load()
						res, e := client.Retrieve(t.Context(), der, nil)
						require.NoError(t, e)
						require.NotNil(t, res.Certificate)
						if time.Now().Unix() != epoch {
							continue
						}
						require.Equal(t, first+1, served.Load())
						// Exactly at skew the first source works. One second
						// further into the future requires the healthy source.
						require.Equal(t, second+int32(delta), contacts.Load())
						break
					}
				}
			})
			t.Run("revoked-before-network", func(t *testing.T) {
				revoked, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: acquired.Certificate.SerialNumber, RevocationTime: now.Add(-time.Second)}}}, issuer, caKey)
				require.NoError(t, e)
				before, other := behindRequests.Load(), contacts.Load()
				refused, e := strictClient.Retrieve(t.Context(), der, revoked)
				require.ErrorIs(t, e, certificate.ErrCertificate)
				require.Nil(t, refused.Certificate)
				require.Equal(t, before, behindRequests.Load())
				require.Equal(t, other, contacts.Load())
			})
			require.Zero(t, forbidden.Load())
			t.Run("interruption", func(t *testing.T) {
				base := encode(response)
				cached.Store(&base)
				defer cached.Store(nil)
				checkRetrievalCommit(t, document, der, &served, &contacts)
			})
			t.Run("leaf-refusal", func(t *testing.T) {
				base := encode(response)
				cached.Store(&base)
				defer cached.Store(nil)
				checkLeafAcceptanceFailure(t, document, wire, der, &served, &contacts)
			})
			for _, scenario := range []string{"authenticated-fork-bad-proof", "first-expires-during-fetch",
				"first-already-expired", "truncated-after-checkpoint", "smaller-first", "larger-first", "older-proof-disabled"} {
				t.Run(scenario, func(t *testing.T) {
					// Both statements are signed by the real pair. The first statement
					// cannot validate its companion, but its opinion must survive that failure.
					fork := response
					fork.Checkpoint.Signatures = append([]ldp.TimedCosignature(nil), response.Checkpoint.Signatures...)
					fork.Checkpoint.Root[0] ^= 1
					switch scenario {
					case "smaller-first", "older-proof-disabled":
						previous, e := ldp.ParseResponseV3(olderBytes, ldp.Limits{MaxResponseBytes: retrieval.MaxResponseBytes, MaxLandmarkBytes: retrieval.MaxLandmarkBytes, MaxCheckpointBytes: retrieval.MaxResponseBytes, MaxProofs: retrieval.MaxProofs, MaxHashesPerProof: retrieval.MaxHashesPerProof, MaxSignatures: retrieval.MaxSignatures})
						require.NoError(t, e)
						fork = previous
						fork.Checkpoint.Root[0] ^= 1
					case "larger-first":
						tree, e := merkle.NewTree([][]byte{{1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}}, 8)
						require.NoError(t, e)
						fork.Checkpoint.Root = tree.Root()
						fork.Checkpoint.Size = 8
						fork.Window, e = merkle.BuildPartition([]uint64{0, 7, 8}, tree.SubtreeHash)
						require.NoError(t, e)
					}
					origin, err := certificate.LogOrigin(source.CAID, 1)
					require.NoError(t, err)
					// Delay only the second endpoint. The first signed statement
					// is fresh when authenticated and expired when its peer arrives.
					if scenario == "first-already-expired" {
						for i := range fork.Checkpoint.Signatures {
							fork.Checkpoint.Signatures[i].Timestamp = uint64(time.Now().Unix() - 7200)
						}
					}
					if scenario == "first-expires-during-fetch" {
						until := time.Now().Unix() + 3
						notBefore.Store(until)
						defer notBefore.Store(0)
						for i := range fork.Checkpoint.Signatures {
							fork.Checkpoint.Signatures[i].Timestamp = uint64(until - 3600)
						}
					}
					for i, s := range fork.Checkpoint.Signatures {
						name, e := certificate.Name(s.ID)
						require.NoError(t, e)
						for _, signer := range signers {
							if signer.PublicName() == name {
								sig, e := signer.Sign(origin, s.Timestamp, 0, fork.Checkpoint.Size, fork.Checkpoint.Root)
								require.NoError(t, e)
								fork.Checkpoint.Signatures[i].Signature = sig.Bytes
							}
						}
					}
					policyData := wire
					forkBytes := encode(fork)
					if scenario == "truncated-after-checkpoint" {
						forkBytes = forkBytes[:len(forkBytes)-1]
					}
					if scenario == "older-proof-disabled" {
						cfg := document
						flags := *document.Continuity
						flags.AllowOlderCertificate = false
						cfg.Continuity = &flags
						wireCopy, e := truststate.EncodeTrustGenerationV1(cfg, time.Now(), 1<<20)
						require.NoError(t, e)
						policyData = wireCopy
					}
					fresh := t.TempDir()
					config, anchor := filepath.Join(fresh, "state"), filepath.Join(fresh, "anchor")
					files, e := truststate.OpenGenerationFilesForBootstrap(t.Context(), config, anchor, document.Instance, 1<<20, time.Second)
					require.NoError(t, e)
					defer func() {
						if files != nil {
							require.NoError(t, files.Close())
						}
					}()
					prep, e := files.PrepareLocalGeneration(t.Context(), policyData, truststate.TrustTransitionApproval{PolicyVersion: 1, Digest: sha256.Sum256(policyData), Validation: document.Validation}, nil, time.Now())
					require.NoError(t, e)
					_, e = files.ApplyGeneration(t.Context(), prep, time.Now())
					require.NoError(t, e)
					isolated := client
					isolated.State = files.GenerationStore
					var retained uint64
					if scenario == "older-proof-disabled" {
						base := encode(response)
						cached.Store(&base)
						_, e = isolated.Retrieve(t.Context(), der, nil)
						require.NoError(t, e)
						retained = response.Checkpoint.Size
						isolated.OlderProof = &response.Window
					}
					before := contacts.Load()
					cached.Store(&forkBytes)
					defer cached.Store(nil)
					_, e = isolated.Retrieve(t.Context(), der, nil)
					require.ErrorIs(t, e, truststate.ErrDivergence)
					if retained != 0 {
						require.Equal(t, before, contacts.Load(), "a proven contradiction must stop fallback")
					} else {
						require.Equal(t, before+1, contacts.Load(), "the second signed view is needed without a local head")
					}
					conflict, e := files.PendingConflict(t.Context(), 1)
					require.NoError(t, e)
					require.Equal(t, retained, conflict.Resume.Size)
					if retained != 0 {
						require.Equal(t, response.Checkpoint.Root, conflict.Resume.Root)
					}
					c := conflict.Conflict
					require.Equal(t, min(fork.Checkpoint.Size, response.Checkpoint.Size), c.Size)
					if fork.Checkpoint.Size != response.Checkpoint.Size {
						small, large := fork.Checkpoint, response.Checkpoint
						if small.Size > large.Size {
							small, large = large, small
						}
						require.Equal(t, small.Root, c.First)
						require.Equal(t, large.Root, c.Second)
						require.Equal(t, large.Size, c.SecondSize)
						require.NotEqual(t, small.Root, c.Derived)
						path, e := c.PrefixPath()
						require.NoError(t, e)
						require.True(t, merkle.VerifyConsistency(large.Size, 0, small.Size, path, c.Derived, large.Root))
					}
					require.NoError(t, files.Close())
					files = nil
					inspected, e := truststate.OpenGenerationFilesForUpdate(t.Context(), config, anchor, document.Instance, 1<<20, time.Second)
					require.NoError(t, e)
					after, e := inspected.PendingConflict(t.Context(), 1)
					require.NoError(t, inspected.Close())
					require.NoError(t, e)
					require.Equal(t, conflict, after)
					reopened, e := truststate.OpenGenerationFilesForUse(t.Context(), config, anchor, document.Instance, 1<<20, time.Second)
					require.NoError(t, e)
					defer reopened.Close()
					isolated.State = reopened.GenerationStore
					_, e = isolated.Retrieve(t.Context(), der, nil)
					require.ErrorIs(t, e, truststate.ErrDivergence)
				})
			}
		}
	}
}
