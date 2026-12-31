// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

// The issuer and mirror are required. The third signer is recognized, but
// its vote is only needed when the installed threshold is three.
func newQuorumReader(t *testing.T, threshold int) *crossReader {
	t.Helper()
	r := newCrossReader(t, 2)
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	r.f.keys = append(r.f.keys, key)
	r.doc.Cosigners = append(r.doc.Cosigners, GenerationCosigner{
		ID: []byte{3}, Role: "witness", Algorithm: "ML-DSA-44", Public: key.Public().(*mldsa.PublicKey).Bytes(),
	})
	r.f.document.Cosigners = r.doc.Cosigners
	r.doc.MinimumValid = threshold
	r.doc.Limits.MaxCosignatures = 3
	r.doc.LDP.MaxSignatures = 3
	r.doc.PolicyVersion++
	r.install(t)
	r.advance(t, sourceFiles, 0, 1)
	return r
}

// Authenticate the same checkpoint, source and partition as the durable SDK.
// Recompute the response snapshot after varying the votes so a stale snapshot
// cannot cause a false positive on a signature regression.
func (r *crossReader) authenticateVotes(t *testing.T, v *GenerationVerifier, p GenerationLiveEvidenceV1, now time.Time, encodable bool) error {
	t.Helper()
	policy, err := v.policyAt(now)
	require.NoError(t, err)
	policy.Landmarks = []certificate.GenericLandmark{p.Landmark}
	source, err := certificate.ParseGenericSource(r.f.relative, policy)
	require.NoError(t, err)
	data, err := ledger.MarshalActiveLandmarks(1, []ledger.Landmark{{Number: 1, Size: 1, Expires: p.Landmark.ExpiresAt}, {}}, now)
	require.NoError(t, err)
	response := ldp.ResponseV3{
		Landmarks: data, Checkpoint: *p.Log.LDP, Window: *p.Log.Partition,
		Certificate: ldp.SubtreeProof{Source: source.Interval, SourceRoot: source.Root, TargetSize: p.Log.Size, TargetRoot: p.Log.Root, Consistency: p.Log.Subtrees[0].Consistency},
	}
	origin, err := certificate.LogOrigin(r.doc.Instance.CAID, p.Log.Number)
	require.NoError(t, err)
	response.Snapshot = ldp.SnapshotID(origin, response)
	// Unordered, duplicate and zero-time signatures are refused by the
	// encoder itself. Exercise the HTTPS client with every encodable set.
	require.Equal(t, encodable, response.Snapshot != ([32]byte{}))
	if encodable {
		response = r.fetchVotes(t, response)
	}
	_, h := v.CapturedHead()
	f := r.doc.freshness(sourceLDP)
	_, err = ldp.AuthenticateResponseV3(response, source, policy, &ldp.LocalHead{Size: h.Size, Root: h.Root}, now,
		ldp.Freshness{MaxAge: f.maxAge, MaxFutureSkew: f.futureSkew}, r.doc.LDP.MaxLandmarkBytes, r.doc.LDP.MaxActiveLandmarks)
	return err
}

func (r *crossReader) fetchVotes(t *testing.T, response ldp.ResponseV3) ldp.ResponseV3 {
	t.Helper()
	cfg := *r.doc.LDP
	wire, err := ldp.MarshalResponseV3(response, ldp.Limits{
		MaxResponseBytes: cfg.MaxResponseBytes, MaxLandmarkBytes: cfg.MaxLandmarkBytes, MaxCheckpointBytes: cfg.MaxResponseBytes,
		MaxProofs: cfg.MaxProofs, MaxHashesPerProof: cfg.MaxHashesPerProof, MaxSignatures: cfg.MaxSignatures,
	})
	require.NoError(t, err)
	// Serve the immutable signed bytes only. All validation uses the real
	// client, authenticator, cosigners, PKIX chain and NoSQL-backed reader.
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.RequestURI != "/1/ldp?v=3&st=0&ed=1" {
			t.Error("unexpected LDP request")
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(wire)
	}))
	defer endpoint.Close()
	base := endpoint.URL + "/1/ldp"
	cfg.AllowedBaseURIs = []string{base}
	cfg.AllowedCIDRs = []string{"127.0.0.1/32", "::1/128"}
	cfg.TLSRootsDER = [][]byte{endpoint.Certificate().Raw}
	client, err := ldp.NewClient(cfg)
	require.NoError(t, err)
	defer client.Close()
	got, err := client.FetchV3(t.Context(), base, ldp.RequestV3{Subtree: response.Certificate.Source})
	require.NoError(t, err)
	require.Equal(t, response, got)
	return got
}

func TestContinuityQuorum(t *testing.T) {
	for _, tc := range []struct {
		name      string
		threshold int
		accept    bool
	}{
		{"valid", 2, true},
		{"optional-expired", 2, true},
		{"optional-exact-expiry", 2, true},
		{"optional-future", 2, true},
		{"optional-bad-signature", 2, true},
		{"required-absent", 2, false},
		{"required-bad-signature", 2, false},
		{"threshold-insufficient", 3, false},
		{"threshold-expired", 3, false},
		{"duplicate", 2, false},
		{"unordered", 2, false},
		{"optional-zero-time", 2, false},
		{"optional-truncated", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newQuorumReader(t, tc.threshold)
			v := r.verifier(t)
			p := r.packet(t, v, sourceLDP, 1, 2, 0)
			c := p.Log.LDP
			votes := c.Signatures
			replaceTime := func(delta time.Duration) {
				f := r.f
				f.now = f.now.Add(delta)
				votes[2] = signedLDPCheckpoint(t, f, c.Size, c.Root).Signatures[2]
			}
			switch tc.name {
			case "optional-expired", "threshold-expired":
				replaceTime(-121 * time.Second)
			case "optional-exact-expiry":
				replaceTime(-120 * time.Second)
			case "optional-future":
				replaceTime(time.Hour)
			case "optional-bad-signature":
				votes[2].Signature[0] ^= 1
			case "required-absent":
				c.Signatures = []ldp.TimedCosignature{votes[0], votes[2]}
			case "required-bad-signature":
				votes[1].Signature[0] ^= 1
			case "threshold-insufficient":
				c.Signatures = votes[:2]
			case "duplicate":
				votes[2] = votes[1]
			case "unordered":
				votes[1], votes[2] = votes[2], votes[1]
			case "optional-zero-time":
				votes[2].Timestamp = 0
			case "optional-truncated":
				votes[2].Signature = votes[2].Signature[:len(votes[2].Signature)-1]
			}
			before := r.capture(t)
			encodable := tc.name != "duplicate" && tc.name != "unordered" && tc.name != "optional-zero-time"
			transportErr := r.authenticateVotes(t, v, p, r.f.now, encodable)
			checkErr := v.CheckLDPTargets(t.Context(), *c, nil)
			require.Equal(t, before, r.capture(t))
			live, storeErr := v.AcquireSubtree(t.Context(), crossBytes(t, p), time.Hour, 0, r.f.now)
			if tc.accept {
				require.NoError(t, transportErr)
				require.NoError(t, checkErr)
				require.NoError(t, storeErr)
				_, err := live.VerifyRelative(t.Context(), r.f.relative, time.Now())
				require.NoError(t, err)
				r.reopen(t, false)
				r.checkHead(t, 2)
			} else {
				require.ErrorIs(t, transportErr, ldp.ErrEncoding)
				require.ErrorIs(t, checkErr, ldp.ErrEncoding)
				require.ErrorIs(t, storeErr, ldp.ErrEncoding)
				require.Nil(t, live)
				require.Equal(t, before, r.capture(t))
				r.reopen(t, false)
				r.checkHead(t, 1)
			}
		})
	}
}

// The caller's earlier observation time cannot authorize a native commit.
// Only one required signature expires. CRL, certificate, generation, landmark
// and all other signatures remain current throughout both observations.
func TestContinuityQuorumExpiresBeforeCommit(t *testing.T) {
	r := newQuorumReader(t, 2)
	v := r.verifier(t)
	initial := r.f.now.Add(-2 * time.Second)
	p := r.packet(t, v, sourceLDP, 1, 2, 2*time.Second)
	c := p.Log.LDP
	recent := c.Signatures[1]
	f := r.f
	f.now = initial.Add(-119 * time.Second)
	c.Signatures[1] = signedLDPCheckpoint(t, f, c.Size, c.Root).Signatures[1]
	before := r.capture(t)
	require.NoError(t, r.authenticateVotes(t, v, p, initial, true))
	require.ErrorIs(t, r.authenticateVotes(t, v, p, initial.Add(time.Second), true), ldp.ErrEncoding)
	live, err := v.AcquireSubtree(t.Context(), crossBytes(t, p), time.Hour, 0, initial)
	require.ErrorIs(t, err, ErrValidationExpired)
	require.Nil(t, live)
	require.Equal(t, before, r.capture(t))
	r.reopen(t, false)
	r.checkHead(t, 1)
	c.Signatures[1] = recent
	v = r.verifier(t)
	require.NoError(t, r.authenticateVotes(t, v, p, time.Now(), true))
	require.NoError(t, r.submit(t, v, p))
	r.checkHead(t, 2)
}

func TestContinuityStrictOptional(t *testing.T) {
	for _, source := range []string{sourcePublic, sourcePrivate} {
		t.Run(source+"-exact-age", func(t *testing.T) {
			r := newQuorumReader(t, 3)
			v := r.verifier(t)
			p := r.packet(t, v, source, 1, 2, time.Second)
			p.Log.Cosigners[2] = r.packet(t, v, source, 1, 2, 120*time.Second).Log.Cosigners[2]
			stamp := r.f.now.Truncate(time.Second)
			for _, shift := range []time.Duration{-1, 0, 1} {
				bounds := r.doc.freshness(source)
				err := authenticateGenerationTarget(t.Context(), r.doc, p.Log, stamp.Add(shift), &bounds)
				if shift < 0 {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ErrState)
				}
			}
		})
	}
	for _, source := range []string{sourceFiles, sourcePrivate, sourcePublic} {
		t.Run(source, func(t *testing.T) {
			for _, scenario := range []string{"absent", "valid", "invalid", "expired", "future", "hidden", "duplicate", "malformed", "mandatory-invalid", "threshold-invalid", "threshold-expired", "optional-fork"} {
				t.Run(scenario, func(t *testing.T) {
					threshold := 2
					if scenario == "threshold-invalid" || scenario == "threshold-expired" {
						threshold = 3
					}
					r := newQuorumReader(t, threshold)
					v := r.verifier(t)
					p := r.packet(t, v, source, 1, 2, 0)
					items := p.Log.Cosigners
					switch scenario {
					case "absent":
						p.Log.Cosigners = items[:2]
					case "malformed":
						items[2].Note[len(items[2].Note)-8] = '!'
					case "invalid", "threshold-invalid", "mandatory-invalid", "optional-fork":
						if scenario == "optional-fork" {
							invalid := r.f.signedSize(t, 1, 1, p.Log.Root)
							invalid.Subtrees = nil
							p.Log = invalid
							items = invalid.Cosigners
						}
						i := 2
						if scenario == "mandatory-invalid" {
							i = 0
						}
						note := items[i].Note
						at := bytes.LastIndexByte(note, ' ') + 1
						raw, err := base64.StdEncoding.DecodeString(string(note[at : len(note)-1]))
						require.NoError(t, err)
						raw[len(raw)-1] ^= 1
						base64.StdEncoding.Encode(note[at:], raw)
					case "expired", "future", "threshold-expired":
						age := 24 * time.Hour
						if scenario == "future" {
							age = -age
						}
						items[2] = r.packet(t, v, source, 1, 2, age).Log.Cosigners[2]
					case "hidden", "duplicate":
						i := 2
						if scenario == "duplicate" {
							i = 0
						}
						_, line, ok := bytes.Cut(items[i].Note, []byte("\n\n"))
						require.True(t, ok)
						items[0].Note = append(items[0].Note, line...)
						p.Log.Cosigners = items[:2]
					}
					before := r.capture(t)
					err := r.submit(t, v, p)
					if scenario == "optional-fork" {
						require.ErrorIs(t, err, ErrDivergence)
						alarm, e := r.store.PendingConflict(t.Context(), 1)
						require.NoError(t, e)
						require.Equal(t, p.Log.Root, alarm.Conflict.Second)
					} else if scenario == "valid" || scenario == "absent" || scenario == "expired" || scenario == "invalid" || scenario == "future" {
						require.NoError(t, err)
						r.checkHead(t, 2)
					} else {
						require.ErrorIs(t, err, ErrState)
						require.Equal(t, before, r.capture(t))
						r.checkHead(t, 1)
					}
				})
			}
		})
	}
}
