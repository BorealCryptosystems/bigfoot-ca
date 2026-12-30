// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func startupPlan(t *testing.T, cfg *config.Config, store *registry.Store, spec registry.RevisionSpec) *config.IssuerPlan {
	t.Helper()
	plan, err := config.ParseIssuerPlan(startupSelectionDocument(t, cfg, store, spec), "ca.json", config.IssuerInputs{})
	require.NoError(t, err)
	return plan
}

func startupSelectionDocument(t *testing.T, cfg *config.Config, store *registry.Store, spec registry.RevisionSpec) []byte {
	t.Helper()
	var roots []string
	var entries []map[string]any
	for _, v := range spec.Issuers {
		chain, err := store.LoadPath(v.Path)
		require.NoError(t, err)
		root := filepath.Join(t.TempDir(), "root.crt")
		require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.DER[0]}), 0600))
		roots = append(roots, root)
		profile := map[string]any{"name": v.Profile.Name}
		if v.Profile.Curve != "" {
			profile["curve"] = v.Profile.Curve
		}
		if v.Profile.Bits != 0 {
			profile["bits"] = v.Profile.Bits
		}
		parent := map[string]any{"mode": "recorded"}
		if v.MaxAgeSeconds != 0 {
			parent = map[string]any{"mode": "fresh", "maxAgeSeconds": v.MaxAgeSeconds}
		}
		states := map[decision.IssuerState]string{
			decision.Active: "active", decision.Restricted: "restricted",
			decision.RevocationOnly: "revocation-only", decision.Retired: "retired",
			decision.Prepared: "prepared",
		}
		entries = append(entries, map[string]any{
			"generation": v.Path.Generation, "version": hex.EncodeToString(v.Path.Version[:]),
			"chain": hex.EncodeToString(v.Path.Chain[:]), "keyRef": hex.EncodeToString(v.KeyRef[:]),
			"crlScope": hex.EncodeToString(v.CRLScope[:]), "profile": profile,
			"state": states[v.State], "parentStatus": parent,
		})
	}
	bindings := []map[string]any{}
	for _, b := range spec.Bindings {
		row := map[string]any{"protocol": b.Protocol, "provisioner": b.Provisioner}
		if b.Fixed != uuid.Nil {
			row["fixed"] = b.Fixed
		} else {
			row["native"] = map[string]any{"allowed": b.Allowed, "default": b.Default}
		}
		bindings = append(bindings, row)
	}
	doc, err := json.Marshal(map[string]any{
		"root": roots, "issuers": entries, "issuerBindings": bindings,
		"authority": map[string]any{
			"authorityId": store.AuthorityID(), "provisioners": cfg.AuthorityConfig.Provisioners,
		},
	})
	require.NoError(t, err)
	return doc
}

func startupInput(t *testing.T, cfg *config.Config, f issuerListenerFixture) IssuerStartup {
	t.Helper()
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	return IssuerStartup{
		Revision: head, Plan: startupPlan(t, cfg, f.store, proposal.Spec),
		Sources:    map[registry.Digest]issuers.Source{f.source.Reference(): f.source},
		OtherRoles: []identity.PublicKey{},
	}
}

func TestIssuerStartupReopensRecordedSelection(t *testing.T) {
	for _, mode := range []string{"embedded", "configured"} {
		t.Run(mode, func(t *testing.T) { runIssuerStartupSelection(t, mode == "configured") })
	}
}

func runIssuerStartupSelection(t *testing.T, configured bool) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	// File provisioners use their stable name/key identity. The explicit ID
	// used by the runtime-only fixture is deliberately not serialized.
	prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
	prov.ID = ""
	provisionerID := prov.GetID()
	f := activateIssuerListener(t, cfg, boundProvisioner)
	first, err := f.store.LoadProposal(f.assignment.Revision.Candidate)
	require.NoError(t, err)
	next, source, raw := registerNextIssuer(t, f.store, f.url+"-next")
	spec := first.Spec
	spec.Issuers = append(spec.Issuers, next)
	// Both CA generations are selectable. Only the recorded ML-DSA subject
	// row grants issuance; startup must not manufacture an ECDSA grant.
	spec.Bindings = append(spec.Bindings, registry.IssuerBinding{
		Protocol: registry.Native, Provisioner: provisionerID,
		Allowed: []uuid.UUID{f.assignment.Path.Generation, next.Path.Generation}, Default: next.Path.Generation,
	})
	rules := listenerRules(spec.Issuers)
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	rules.Certificates = []decision.Policy{{
		Scope: decision.Scope{
			Generation: next.Path.Generation, Protocol: decision.Native, Provisioner: provisionerID,
			Population: "all", Signer: next.Profile,
			Subject: decision.Profile{Algorithm: next.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
		},
		Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted,
	}}
	rules.Revocation = []authority.RevocationGrant{{Token: true, Policy: decision.Policy{Scope: rules.Certificates[0].Scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	f.changeListener(t, spec, rules, []issuers.Source{f.source, source}, next.CRLScope)
	input := startupInput(t, cfg, f)
	input.Sources[source.Reference()] = source
	document, err := f.store.LoadPolicyDocument(input.Revision.Candidate)
	require.NoError(t, err)
	before, err := f.store.CRLStatus(next.CRLScope)
	require.NoError(t, err)
	require.NoError(t, f.service.Runtime().Close())
	require.NoError(t, f.store.Close())
	store, err := registry.Open(f.home, f.config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	guard, err := registry.NewGuard([]*registry.Store{store}, 300*time.Second, 32)
	require.NoError(t, err)
	if configured {
		cfg = managedStartupConfiguration(t, cfg, store, input.Plan.Spec())
	}
	service, err := ReopenIssuerService(t.Context(), cfg, store, guard, input)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Runtime().Close()) })
	status, err := service.Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, input.Revision, status.Revision)
	after, err := store.CRLStatus(next.CRLScope)
	require.NoError(t, err)
	require.Equal(t, before, after)
	retained, err := store.LoadPolicyDocument(input.Revision.Candidate)
	require.NoError(t, err)
	require.Equal(t, document, retained)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	if configured {
		root, err := authority.LoadServiceTLSRoot(cfg.ServiceTLS.Root)
		require.NoError(t, err)
		roots.AddCert(root)
	}
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	leaf := client.issue(t, "opened.example", true, next.Path.Generation, http.StatusCreated)
	chain, err := store.LoadPath(next.Path)
	require.NoError(t, err)
	require.Equal(t, raw, chain.DER[len(chain.DER)-1])
	require.Equal(t, raw, leaf.issuer.Raw)
	require.NoError(t, leaf.cert.CheckSignatureFrom(leaf.issuer))
	client.issue(t, "denied.example", false, f.assignment.Path.Generation, http.StatusForbidden)
	require.NoError(t, service.Runtime().Close())
	client.issue(t, "closed.example", true, next.Path.Generation, http.StatusServiceUnavailable)
}

func TestIssuerStartupRefusalsPreserveState(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	f := activateIssuerListener(t, cfg, "")
	input := startupInput(t, cfg, f)
	require.NoError(t, f.service.Runtime().Close())
	before, err := f.store.CRLStatus(f.ref)
	require.NoError(t, err)
	proposal, err := f.store.LoadProposal(input.Revision.Candidate)
	require.NoError(t, err)
	mismatch := proposal.Spec
	mismatch.Issuers[0].State = decision.Restricted
	changed := startupPlan(t, cfg, f.store, mismatch)
	cert, err := x509.ParseCertificate(f.issuer)
	require.NoError(t, err)
	key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	for _, name := range []string{"stale", "candidate", "plan", "nil-plan", "roles", "overlap", "source", "listener", "canceled"} {
		t.Run(name, func(t *testing.T) {
			selected := input
			serviceConfig := *cfg
			ctx := t.Context()
			switch name {
			case "stale":
				selected.Revision.Number++
			case "candidate":
				selected.Revision.Candidate = sha256.Sum256([]byte("different"))
			case "plan":
				selected.Plan = changed
			case "nil-plan":
				selected.Plan = nil
			case "roles":
				selected.OtherRoles = nil
			case "overlap":
				selected.OtherRoles = []identity.PublicKey{key}
			case "source":
				selected.Sources = nil
			case "listener":
				serviceConfig.InsecureAddress = "127.0.0.1:1"
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			service, err := ReopenIssuerService(ctx, &serviceConfig, f.store, f.guard, selected)
			require.Error(t, err)
			require.Nil(t, service)
			if name == "canceled" {
				require.ErrorIs(t, err, context.Canceled)
			}
			actual, err := f.store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, input.Revision, actual)
			state, err := f.store.CRLStatus(f.ref)
			require.NoError(t, err)
			require.Equal(t, before, state)
		})
	}
	// Refusals leave the owner's store usable and no catalog or guard lease
	// prevents a subsequent, independently authorized startup.
	service, err := ReopenIssuerService(t.Context(), cfg, f.store, f.guard, input)
	require.NoError(t, err)
	require.NoError(t, service.Runtime().Close())
}

func TestIssuerStartupRequiresCanonicalPolicies(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	f := activateIssuerListener(t, cfg, "")
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	for _, payload := range []string{
		string(raw[:len(raw)-1]) + `,"Unknown":true}`,
		string(raw[:len(raw)-1]) + `,"LifetimeSeconds":3600}`,
		`{"Publication":null,"Revocation":null,"Certificates":null,"LifetimeSeconds":18446744073709551615}`,
	} {
		policy, err := registry.PolicyDocumentDigest([]byte(payload))
		require.NoError(t, err)
		candidate := proposal
		candidate.Expected, candidate.Previous = head.Number, head.Candidate
		candidate.Policy = policy
		ref, err := f.store.PrepareRevision(candidate, time.Now())
		require.NoError(t, err)
		require.NoError(t, f.store.StorePolicyDocument(ref, []byte(payload)))
		_, err = storedIssuerPolicies(f.store, ref, time.Now())
		require.Error(t, err)
		require.True(t, errors.Is(err, registry.ErrStore) || errors.Is(err, registry.ErrInvalid))
	}
	actual, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, actual)
}

func TestIssuerStartupDoesNotRepairPublication(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	first := makeTransitionIssuer(t, "pending", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	var cut atomic.Bool
	f.openTransition(t, cfg, &cut)
	first.register(t, f.store)
	f.source = first.source
	spec := registry.RevisionSpec{Issuers: []registry.IssuerSpec{first.spec}}
	f.changeListener(t, spec, listenerRules(spec.Issuers), []issuers.Source{first.source}, first.spec.CRLScope)
	input := startupInput(t, cfg, f)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	cut.Store(true)
	err = instance.auth.ScopedLists().Publish(t.Context(), first.spec.CRLScope)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, cut.Load())
	before, err := f.store.CRLStatus(first.spec.CRLScope)
	require.NoError(t, err)
	require.NotNil(t, before.Pending)
	require.NotZero(t, before.Staged)
	require.NoError(t, instance.Stop())
	require.NoError(t, f.service.Runtime().Close())
	require.NoError(t, f.store.Close())
	store, err := registry.Open(f.home, f.config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	guard, err := registry.NewGuard([]*registry.Store{store}, 300*time.Second, 32)
	require.NoError(t, err)
	service, err := ReopenIssuerService(t.Context(), cfg, store, guard, input)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.Nil(t, service)
	after, err := store.CRLStatus(first.spec.CRLScope)
	require.NoError(t, err)
	require.Equal(t, before, after)
	head, err := store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, input.Revision, head)
}
