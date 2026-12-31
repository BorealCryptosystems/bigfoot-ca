// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerContinuityLocal(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, partition := range []bool{false, true} {
			name := string(engine) + "/continuous"
			if partition {
				name = string(engine) + "/partitioned"
			}
			t.Run(name, func(t *testing.T) {
				f := newIssuerContinuityFixture(t, engine, partition)
				s, err := registry.Open(f.directory, f.config)
				require.NoError(t, err)
				open := true
				t.Cleanup(func() {
					if open {
						require.NoError(t, s.Close())
					}
				})
				doc := IssuerContinuityFile{Request: f.document.Request}
				f.write(t, doc)
				result, err := InspectIssuerContinuity(t.Context(), s, f.file, 1<<20)
				require.NoError(t, err)
				require.Equal(t, f.target, result.Target)
				require.Equal(t, f.scope, result.Scope)
				require.Nil(t, result.Candidate)
				_, err = s.LoadPath(f.target)
				require.Error(t, err, "inspection must not register the target")
				approved := f.write(t, f.document)
				result, err = InspectIssuerContinuity(t.Context(), s, f.file, 1<<20)
				require.NoError(t, err)
				require.Equal(t, approved, result.Document)
				require.Equal(t, f.document.Proof.Candidate, *result.Candidate)
				before, err := s.CRLStatus(f.document.Request.SourceScope)
				require.NoError(t, err)
				receipt, err := s.Receipt(f.issued)
				require.NoError(t, err)
				_, err = CheckIssuerContinuity(t.Context(), s, f.file, 1<<20)
				require.Error(t, err, "inspection is not admission")
				prepared, err := PrepareIssuerContinuity(t.Context(), s, f.file, 1<<20, approved)
				require.NoError(t, err)
				require.Equal(t, result, prepared)
				require.NoError(t, s.Close())
				open = false
				s, err = registry.Open(f.directory, f.config)
				require.NoError(t, err)
				open = true
				checked, err := CheckIssuerContinuity(t.Context(), s, f.file, 1<<20)
				require.NoError(t, err)
				require.Equal(t, result, checked)
				plan := planService{owner: &LocalIssuerService{store: s}}
				q := *f.document.Proposal
				for _, entry := range q.Spec.Issuers {
					id := entry.Path.Generation
					got, e := plan.generation(q, id.String())
					require.NoError(t, e)
					require.Equal(t, id, got)
				}
				_, err = plan.generation(q, uuid.NewString())
				require.ErrorIs(t, err, registry.ErrMissing)
				if partition {
					_, err = plan.generation(q, "Issuing CA")
					require.ErrorIs(t, err, registry.ErrConflict)
				}
				_, err = PrepareIssuerContinuity(t.Context(), s, f.file, 1<<20, approved)
				require.ErrorIs(t, err, registry.ErrConflict)
				doc = f.document
				doc.Proof = nil
				f.write(t, doc)
				_, err = CheckIssuerContinuity(t.Context(), s, f.file, 1<<20)
				require.NoError(t, err, "reading needs the exact proposal, not resubmission of the proof")
				after, err := s.CRLStatus(f.document.Request.SourceScope)
				require.NoError(t, err)
				require.Equal(t, before, after, "preparation must not change CRL publication")
				afterReceipt, err := s.Receipt(f.issued)
				require.NoError(t, err)
				require.Equal(t, receipt, afterReceipt)
				candidate, err := s.PrepareRevision(*f.document.Proposal, time.Now().UTC())
				require.NoError(t, err, "the archived dossier must satisfy the real revision preparation consumer")
				require.Equal(t, f.document.Proof.Candidate, candidate)
				head, err := s.CurrentRevision()
				require.NoError(t, err)
				require.Equal(t, registry.Revision{Number: f.config.Revision}, head)
			})
		}
	}
}

func TestIssuerContinuityRefusals(t *testing.T) {
	f := newIssuerContinuityFixture(t, registry.Bolt, false)
	s, err := registry.Open(f.directory, f.config)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	original, err := json.Marshal(f.document)
	require.NoError(t, err)
	for name, change := range map[string]func(*IssuerContinuityFile){
		"no proposal":        func(d *IssuerContinuityFile) { d.Proposal, d.Proof = nil, nil },
		"no proof":           func(d *IssuerContinuityFile) { d.Proof = nil },
		"foreign authority":  func(d *IssuerContinuityFile) { d.Request.Authority = uuid.New() },
		"wrong revision":     func(d *IssuerContinuityFile) { d.Request.Revision++ },
		"other candidate":    func(d *IssuerContinuityFile) { d.Proof.Candidate[0] ^= 1 },
		"other target":       func(d *IssuerContinuityFile) { d.Request.Target = uuid.New() },
		"other key":          func(d *IssuerContinuityFile) { d.Request.KeyRef[0] ^= 1 },
		"other scope":        func(d *IssuerContinuityFile) { d.Request.SourceScope[0] ^= 1 },
		"foreign proposal":   func(d *IssuerContinuityFile) { d.Proposal.Authority = uuid.New() },
		"stale proposal":     func(d *IssuerContinuityFile) { d.Proposal.Expected++ },
		"wrong previous":     func(d *IssuerContinuityFile) { d.Proposal.Previous[0] ^= 1 },
		"wrong participant":  func(d *IssuerContinuityFile) { d.Proposal.Participants[0] = uuid.New() },
		"wrong continuity":   func(d *IssuerContinuityFile) { d.Proposal.Spec.Issuers[1].ContinuityFrom = uuid.New() },
		"wrong target scope": func(d *IssuerContinuityFile) { d.Proposal.Spec.Issuers[1].CRLScope[0] ^= 1 },
		"no exclusion":       func(d *IssuerContinuityFile) { d.Proof.Exclusion = registry.Digest{} },
		"no reports":         func(d *IssuerContinuityFile) { d.Proof.Readings = nil },
		"stale source":       func(d *IssuerContinuityFile) { d.Proof.SourceChange++ },
		"damaged trial":      func(d *IssuerContinuityFile) { d.Proof.TrialLeaf[len(d.Proof.TrialLeaf)-1] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			var doc IssuerContinuityFile
			require.NoError(t, json.Unmarshal(original, &doc))
			change(&doc)
			approved := f.write(t, doc)
			_, err := PrepareIssuerContinuity(t.Context(), s, f.file, 1<<20, approved)
			require.Error(t, err)
			_, err = s.LoadPath(f.target)
			require.Error(t, err, "refusal must not register the target")
		})
	}
	approved := f.write(t, f.document)
	wrong := approved
	wrong[0] ^= 1
	_, err = PrepareIssuerContinuity(t.Context(), s, f.file, 1<<20, wrong)
	require.ErrorIs(t, err, ErrIssuerServiceFile)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = PrepareIssuerContinuity(ctx, s, f.file, 1<<20, approved)
	require.ErrorIs(t, err, context.Canceled)
	for _, limit := range []int{-1, 0, len(original) - 1} {
		_, err = InspectIssuerContinuity(t.Context(), s, f.file, limit)
		require.Error(t, err)
	}
	_, err = InspectIssuerContinuity(nil, s, f.file, 1<<20)
	require.ErrorIs(t, err, registry.ErrInvalid)
	_, err = InspectIssuerContinuity(t.Context(), nil, f.file, 1<<20)
	require.ErrorIs(t, err, registry.ErrInvalid)
	for _, raw := range [][]byte{
		append(append([]byte{}, original...), []byte(" {}")...),
		append([]byte(`{"unknown":true,`), original[1:]...),
		append([]byte(`{"request":{},`), original[1:]...),
		append([]byte(`{"REQUEST":{},`), original[1:]...),
		[]byte(`{"request":`),
	} {
		require.NoError(t, os.WriteFile(f.file, raw, 0600))
		_, err = InspectIssuerContinuity(t.Context(), s, f.file, 1<<20)
		require.Error(t, err)
	}
	_, err = s.LoadPath(f.target)
	require.Error(t, err)
}
