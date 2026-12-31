// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/testutil"
)

// A single service isolates the registry backend from the two-replica
// synchronization exercised separately by TestIssuerGuidedSharedSQL.
func TestIssuerGuidedSameDNSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), false, &target, &target, guidedRun{sameDN: true})
		})
	}
}

func TestIssuerGuidedRetirementSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{retire: true})
		})
	}
}

// Only the instrumented test build can interrupt the second server.
var interruptGuidedActivation func(*testing.T, string, **issuerProcess, issuerProcessInput, *AdminClient, *AdminClient, *authority.IssuerPlanView, authority.IssuerPlanApproval) *authority.IssuerPlanView

type issuerWriteRequest struct {
	create *authority.IssuerPlanRequest
	plan   *authority.IssuerPlanView
	load   *authority.IssuerPlanImport
	apply  *authority.IssuerPlanApproval
}

type guidedRun struct {
	observeSignatures func(*CA) func(*testing.T)
	interrupt         func(*testing.T, **issuerProcess, issuerProcessInput, *AdminClient, issuerWriteRequest)
	continuous        bool
	sameDN            bool
	cut               string
	onlyARequired     bool
	observe           bool
	retire            bool
	coverage          bool
}
