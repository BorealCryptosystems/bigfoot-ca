// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func TestIssuerGuidedTrafficSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{observe: true})
		})
	}
}

// Exercise authenticated reads across each decision, independently of the
// write clients. Never accept a regression or two candidates for one revision.
func observeCurrent(t *testing.T, client *AdminClient, from uint64, label string, started *time.Time) func(*authority.IssuerPlanView) {
	t.Helper()
	before, err := client.GetIssuerRevisionWithContext(t.Context(), "")
	require.NoError(t, err)
	require.Equal(t, from, before.Revision)
	type observation struct {
		at        time.Time
		conflicts int
		last      *authority.RevisionView
		reads     int
		err       error
	}
	result := make(chan observation, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	go func() {
		state := observation{last: before}
		defer func() { result <- state }()
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				state.err = ctx.Err()
				return
			case <-ticker.C:
				v, e := client.GetIssuerRevisionWithContext(ctx, "")
				if e != nil {
					// A read straddling the commit can be refused by the final
					// revision check. Count this separately, and only permit it
					// immediately before observing the expected successor.
					var problem *IssuerAdminError
					if errors.As(e, &problem) && problem.HTTPStatus == http.StatusConflict && state.conflicts == 0 {
						state.conflicts++
						continue
					}
					state.err = e
					return
				}
				state.reads++
				if v.Authority != before.Authority || v.Epoch != before.Epoch || v.Revision < from || v.Revision > from+1 || v.Revision == from && (v.Candidate != before.Candidate || state.conflicts != 0) {
					state.err = registry.ErrConflict
					return
				}
				state.last = v
				if v.Revision == from+1 {
					state.at = time.Now()
					return
				}
			}
		}
	}()
	return func(after *authority.IssuerPlanView) {
		defer cancel()
		state := <-result
		require.NoError(t, state.err)
		require.Equal(t, after.Revision, state.last.Revision)
		require.Equal(t, after.Candidate, state.last.Candidate)
		t.Logf("replica=%s observed_us=%d", label, state.at.Sub(*started).Microseconds())
		t.Logf("revision %d to %d under %d live reads, %d conflicting reads", from, after.Revision, state.reads, state.conflicts)
	}
}
