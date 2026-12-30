// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerIndependentExceptionsHTTP(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, public := budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	signer := transitionSigner(t, cfg)
	e := makeTransitionIssuer(t, "exceptions", cfg.InsecureAddress, false)
	root := filepath.Join(t.TempDir(), "holder.pem")
	require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.parent.Raw}), 0600))
	cfg.Root = append(cfg.Root, root)
	f := transitionSite(t, e)
	f.openTransition(t, cfg, nil)
	e.register(t, f.store)
	initial, _ := f.transitionRights(t, []transitionIssuer{e}, e.spec.CRLScope, decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow})
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	proposal, err := f.store.LoadProposal(initial.Activation.Candidate)
	require.NoError(t, err)
	rules := initial.Policies
	row := &rules.Certificates[0]
	row.CertificateSigning = decision.ByException
	now := time.Now().UTC()
	issueEnd := now.Add(30 * time.Second)
	for _, op := range []decision.Operation{decision.Issue, decision.Renew} {
		end := issueEnd
		if op == decision.Renew {
			end = now.Add(2 * time.Minute)
		}
		row.Exceptions = append(row.Exceptions, decision.Exception{Scope: row.Scope, Operation: op, Approved: true,
			Owner: "operator", Reason: "migration", RiskReference: "approved", ReviewAt: now.Add(-time.Minute), EndsAt: end})
	}
	f.changeListener(t, proposal.Spec, rules, []issuers.Source{e.source}, registry.Digest{})
	key := transitionKey(t, false)
	leaf := client.issueWithKey(t, "exceptions.example", key, uuid.Nil, http.StatusCreated)
	holder := client.holder(t, leaf, key)
	renewed := holder.successor(t, "renew", []byte(`{}`), nil, http.StatusCreated)
	renewed.receipt(t, f.store, e)
	holder = client.holder(t, renewed, key)
	holder.successor(t, "rekey", successorBody(t, transitionKey(t, false)), nil, http.StatusForbidden)
	status, err := f.service.Runtime().Current()
	require.NoError(t, err)
	require.Len(t, status.Reviews, 2)
	before := client.readList(t, e)
	// This is a real-clock integration case. The exclusive issue deadline
	// expires while the independently approved renewal grant remains live.
	timer := time.NewTimer(time.Until(issueEnd) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	client.issue(t, "expired-exception.example", false, uuid.Nil, http.StatusForbidden)
	holder.successor(t, "renew", []byte(`{}`), nil, http.StatusCreated).receipt(t, f.store, e)
	holder.successor(t, "rekey", successorBody(t, transitionKey(t, false)), nil, http.StatusForbidden)
	require.Equal(t, before, client.readList(t, e))
	client.revoke(t, leaf)
	_, err = f.store.Revocation(leaf.id)
	require.NoError(t, err)
}
