//go:build bigfoot_ra_faults

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"fmt"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

// Reopen the same replica after each process loss. The same authenticated
// request must resume the existing decision, never issue a second CSR or CRL.
func TestIssuerWriteInterruptionsSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{cut: "reference-written", interrupt: interruptWrites})
		})
	}
}

func interruptWrites(t *testing.T, process **issuerProcess, input issuerProcessInput, client *AdminClient, request issuerWriteRequest) {
	t.Helper()
	var points []string
	var call func() (*authority.IssuerPlanView, error)
	ctx := t.Context()
	switch {
	case request.create != nil:
		points = []string{"plan-reserving", "plan-reserved", "csr-stored"}
		call = func() (*authority.IssuerPlanView, error) {
			return client.CreateIssuerPlanWithContext(ctx, *request.create)
		}
	case request.load != nil:
		points = []string{"path-registering", "path-registered", "parent-recorded", "scope-recorded", "import-stored"}
		call = func() (*authority.IssuerPlanView, error) {
			return client.ImportIssuerPlanWithContext(ctx, request.plan.ID, *request.load)
		}
	case request.apply != nil:
		points = []string{"plan-approving", "candidate-loading", "candidate-loaded", "candidate-prepared", "intent-writing", "intent-written", "before-prepublication", "publication-checked", "policy-writing", string(racut.PlanActivating)}
		call = func() (*authority.IssuerPlanView, error) {
			return client.ApplyIssuerPlanWithContext(ctx, request.plan.ID, *request.apply)
		}
	default:
		t.Fatal("missing request")
	}
	lifetime := t
	for _, point := range points {
		if !t.Run(point, func(t *testing.T) {
			child := *process
			child.expect(t, "arm "+point, "armed")
			done := make(chan error, 1)
			go func() { _, err := call(); done <- err }()
			require.Equal(t, "blocked "+point, child.event(t))
			// Each child is freshly started. Count effects while the call is
			// suspended, before killing it, even if the response was never produced.
			var csr, crl int
			if point == "csr-stored" {
				csr = 1
			}
			if point == "publication-checked" {
				crl = 1
			}
			child.expect(t, "count csr-signing", fmt.Sprintf("calls %d", csr))
			child.expect(t, "count "+string(racut.CRLSigning), fmt.Sprintf("calls %d", crl))
			require.NoError(t, child.process.Kill())
			*process = nil
			require.Error(t, <-child.exit)
			var lost *IssuerAdminOutcomeUnknownError
			require.ErrorAs(t, <-done, &lost)
			*process = startIssuerProcessUntil(t, lifetime, input)
			v, e := client.GetIssuerRevisionWithContext(ctx, "")
			require.NoError(t, e)
			require.Equal(t, input.Service.Revision.Number, v.Revision)
			if point == string(racut.PlanActivating) {
				// Reaching a normal pending response after all previous crashes
				// must reuse the prepublished list, including on the last restart.
				got, e := call()
				require.NoError(t, e)
				require.Equal(t, "waiting-replicas", got.State)
				require.Zero(t, got.Revision)
				require.Equal(t, request.plan.Fingerprint, got.Fingerprint)
				(*process).expect(t, "count "+string(racut.CRLSigning), "calls 0")
				(*process).expect(t, "count csr-signing", "calls 0")
			}
			if point == "csr-stored" || point == "import-stored" {
				got, e := call()
				require.NoError(t, e)
				require.NotEmpty(t, got.CSR)
				if point == "import-stored" {
					require.Equal(t, request.plan.ID, got.ID)
					require.Equal(t, request.load.Version+1, got.Version)
				}
				(*process).expect(t, "count csr-signing", "calls 0")
			}
			t.Logf("boundary=%s count=%d", point, csr+crl)
		}) {
			t.FailNow()
		}
	}
}
