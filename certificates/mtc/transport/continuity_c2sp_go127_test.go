// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/stretchr/testify/require"
)

// Observe calls to the real distribution handlers. To exercise inconsistent
// publication, replace only the note bytes on a successful checkpoint read.
// Both signatures are produced by the real test issuer and mirror.
type c2spProbe struct {
	note        atomic.Pointer[[]byte]
	checkpoints atomic.Int32
	unavailable atomic.Bool
	data        atomic.Int32
}

func (p *c2spProbe) observe(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/checkpoint") {
			p.checkpoints.Add(1)
			if p.unavailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if note := p.note.Load(); note != nil {
				w = c2spReplacement{w, *note}
			}
		} else if strings.Contains(r.URL.Path, "/tile/") || strings.HasSuffix(r.URL.Path, "/landmarks") {
			p.data.Add(1)
		}
		handler.ServeHTTP(w, r)
	})
}

type c2spReplacement struct {
	http.ResponseWriter
	note []byte
}

func (w c2spReplacement) Write(data []byte) (int, error) {
	if w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		return w.ResponseWriter.Write(data)
	}
	w.Header().Del("Content-Length")
	_, err := w.ResponseWriter.Write(w.note)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}

func signedC2SPTarget(t *testing.T, id []byte, size uint64, root merkle.Hash, signers ...*cosign.Signer) []byte {
	return signedAtC2SP(t, uint64(time.Now().Unix()), id, size, root, signers...)
}
func signedAtC2SP(t *testing.T, timestamp uint64, id []byte, size uint64, root merkle.Hash, signers ...*cosign.Signer) []byte {
	t.Helper()
	origin, err := certificate.LogOrigin(id, 1)
	require.NoError(t, err)
	text, err := cosign.NoteText(origin, size, root)
	require.NoError(t, err)
	note := append(text, '\n')
	for _, signer := range signers {
		sig, err := signer.Sign(origin, timestamp, 0, size, root)
		require.NoError(t, err)
		line, err := signer.NoteLine(sig)
		require.NoError(t, err)
		note = append(note, line...)
	}
	return note
}

func checkVoteBoundaries(t *testing.T, view *truststate.GenerationVerifier, source string, id []byte, root merkle.Hash, limits GenerationDistributionLimits, signers ...*cosign.Signer) {
	t.Helper()
	seen := view.DistributionObservation()
	now := seen.ObservedAt()
	past := now.Truncate(time.Second).Add(-10 * time.Second)
	future := now.Truncate(time.Second).Add(10 * time.Second)
	limits.MaxCheckpointAge = now.Sub(past)
	limits.MaxFutureSkew = future.Sub(now)
	for _, tc := range []struct {
		name string
		when time.Time
		ok   bool
	}{
		{"expired", past, false}, {"one-second-left", past.Add(time.Second), true},
		{"skew-equal", future, true}, {"skew-exceeded", future.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			note := signedAtC2SP(t, uint64(tc.when.Unix()), id, 3, root, signers...)
			wire, err := ReadVotesAtForTest(t.Context(), DistributionClient{LogNumber: 1}, view, note, limits, now)
			evidence := truststate.GenerationLogEvidence{Number: 1, Size: 3, Root: root}
			policy, e := view.CurrentPolicy(t.Context(), now)
			require.NoError(t, e)
			for _, s := range policy.Cosigners {
				if s.Required {
					evidence.Cosigners = append(evidence.Cosigners, truststate.GenerationCheckpointEvidence{ID: s.ID, Note: note})
				}
			}
			durable := seen.Check(t.Context(), source, evidence, nil, limits.MaxCheckpointAge, limits.MaxFutureSkew)
			if tc.ok {
				require.NoError(t, err)
				require.NoError(t, durable)
				require.Equal(t, evidence, wire)
			} else {
				require.ErrorIs(t, err, ErrRemote)
				require.ErrorIs(t, durable, truststate.ErrState)
			}
		})
	}
}

func shortObservation(limits *GenerationDistributionLimits) (uint64, time.Time) {
	now := time.Now()
	stamp := now.Truncate(time.Second)
	deadline := now.Add(3 * time.Second)
	limits.MaxCheckpointAge = deadline.Sub(stamp)
	return uint64(stamp.Unix()), deadline
}
