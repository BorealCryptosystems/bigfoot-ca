//go:build bigfoot_ra_faults

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

// A runs in the test process. A CSR has no request context; the test
// observer is installed once per binary. Check deltas, excluding setup.
var (
	parentHook           sync.Once
	parentCSR, parentCRL atomic.Uint64
)

func observeParentSignatures(instance *CA) func(*testing.T) {
	parentHook.Do(func() {
		racut.ObserveChild(func(point racut.Point) {
			if point == "csr-signing" {
				parentCSR.Add(1)
			}
		})
	})
	next := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := racut.With(r.Context(), func(point racut.Point) error {
			if point == racut.CRLSigning {
				parentCRL.Add(1)
			}
			return nil
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
	csr, crl := parentCSR.Load(), parentCRL.Load()
	return func(t *testing.T) {
		t.Helper()
		require.Equal(t, csr+1, parentCSR.Load(), "A must observe the plan CSR signature")
		require.Equal(t, crl+1, parentCRL.Load(), "A must observe the first CRL prepublication")
		t.Log("positive-control A csr=1 crl=1")
	}
}

func (p *issuerProcess) calls(t *testing.T, point racut.Point) int {
	t.Helper()
	p.send(t, "count "+string(point))
	value, ok := strings.CutPrefix(p.event(t), "calls ")
	require.True(t, ok)
	n, err := strconv.Atoi(value)
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, 0)
	return n
}

func TestIssuerConcurrentApplySQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{cut: "concurrent-apply", observeSignatures: observeParentSignatures})
		})
	}
}

// A has already approved the restriction. Hold B after writing its intent,
// before the registry activation, so the competing HTTP call on A really overlaps.
func concurrentApply(t *testing.T, process **issuerProcess, input issuerProcessInput, a, b *AdminClient, winner *authority.IssuerPlanView, approval authority.IssuerPlanApproval) *authority.IssuerPlanView {
	t.Helper()
	ctx := t.Context()
	csrA, crlA := parentCSR.Load(), parentCRL.Load()
	csrB, crlB := (*process).calls(t, "csr-signing"), (*process).calls(t, racut.CRLSigning)
	other, err := b.CreateIssuerPlanWithContext(ctx, authority.IssuerPlanRequest{Name: "competing-revocation", Action: "revocation-only", From: winner.Intent.From})
	require.NoError(t, err)
	require.Equal(t, winner.Base, other.Base)
	require.Equal(t, winner.Previous, other.Previous)
	require.NotEqual(t, winner.Fingerprint, other.Fingerprint)
	loser := authority.IssuerPlanApproval{Name: other.Name, Version: other.Version, Fingerprint: other.Fingerprint}
	overlap := func(plan *authority.IssuerPlanView, vote authority.IssuerPlanApproval) (*authority.IssuerPlanView, *authority.IssuerPlanView) {
		t.Helper()
		child := *process
		point := string(racut.PlanActivating)
		child.expect(t, "arm "+point, "armed")
		type outcome struct {
			view *authority.IssuerPlanView
			err  error
		}
		done := make(chan outcome, 1)
		go func() { v, e := b.ApplyIssuerPlanWithContext(ctx, plan.ID, vote); done <- outcome{v, e} }()
		require.Equal(t, "blocked "+point, child.event(t))
		pending, e := a.ApplyIssuerPlanWithContext(ctx, winner.ID, approval)
		child.expect(t, "resume", "resumed")
		result := <-done
		require.NoError(t, e)
		require.NoError(t, result.err)
		return pending, result.view
	}
	first, staged := overlap(other, loser)
	require.Equal(t, "waiting-replicas", first.State)
	require.Zero(t, first.Revision)
	require.Equal(t, "waiting-replicas", staged.State)
	require.NotEqual(t, first.Decision, staged.Decision)
	require.NotEqual(t, first.Candidate, staged.Candidate)
	assertWaitingCheckpoint(t, input.RuntimeFile, staged)
	// The losing incarnation cannot contribute readiness after restart.
	child := *process
	require.Equal(t, csrB, child.calls(t, "csr-signing"))
	require.Equal(t, crlB, child.calls(t, racut.CRLSigning))
	require.NoError(t, child.process.Kill())
	*process = nil
	require.Error(t, <-child.exit)
	*process = startIssuerProcess(t, input)
	pending, committed := overlap(winner, approval)
	require.Equal(t, "committed", pending.State)
	require.Equal(t, committed.Revision, pending.Revision)
	require.True(t, pending.Adopted)
	require.Equal(t, first.Decision, pending.Decision)
	require.Equal(t, pending.Decision, committed.Decision)
	require.Equal(t, pending.Candidate, committed.Candidate)
	require.Equal(t, winner.Base+1, committed.Revision)
	require.True(t, committed.Adopted)
	for _, client := range []*AdminClient{a, b} {
		seen, e := client.ApplyIssuerPlanWithContext(ctx, winner.ID, approval)
		require.NoError(t, e)
		require.Equal(t, committed.Revision, seen.Revision)
		require.Equal(t, committed.Candidate, seen.Candidate)
		require.Equal(t, committed.Decision, seen.Decision)
		require.True(t, seen.Adopted)
		stale, e := client.GetIssuerPlanWithContext(ctx, other.Name)
		require.NoError(t, e)
		require.Equal(t, "stale", stale.State)
		require.Zero(t, stale.Revision)
		_, e = client.ApplyIssuerPlanWithContext(ctx, other.ID, loser)
		var problem *IssuerAdminError
		require.ErrorAs(t, e, &problem)
		require.Equal(t, http.StatusConflict, problem.HTTPStatus)
	}
	// A new differential against the committed base cannot reuse the
	// fingerprint of the superseded proposal. The guided flow then approves
	// this exact new review using its current fingerprint.
	next, err := b.CreateIssuerPlanWithContext(ctx, authority.IssuerPlanRequest{Name: "old-revocation-only", Action: "revocation-only", From: winner.Intent.From})
	require.NoError(t, err)
	require.Equal(t, committed.Revision, next.Base)
	require.NotEqual(t, other.Previous, next.Previous)
	require.NotEqual(t, other.Fingerprint, next.Fingerprint)
	_, err = a.ApplyIssuerPlanWithContext(ctx, next.ID, authority.IssuerPlanApproval{Name: next.Name, Version: next.Version, Fingerprint: other.Fingerprint})
	var rejected *IssuerAdminError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, http.StatusConflict, rejected.HTTPStatus)
	(*process).expect(t, "count csr-signing", "calls 0")
	(*process).expect(t, "count "+string(racut.CRLSigning), "calls 0")
	require.Equal(t, csrA, parentCSR.Load())
	require.Equal(t, crlA, parentCRL.Load())
	assertActiveCheckpoint(t, input.RuntimeFile, committed)
	t.Logf("api-competition base=%d committed=%d stale=409", winner.Base, committed.Revision)
	return committed
}
