// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
)

// The observer only counts dispatches or interrupts the live handler. The
// CA, HTTPS client, signer, registry and distribution points are real.
func TestRoutedPopulationRecovery(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "old", cfg.InsecureAddress, false)
	next := makeTransitionIssuer(t, "next", cfg.InsecureAddress, true)
	root := filepath.Join(t.TempDir(), "holder.pem")
	require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.parent.Raw}), 0600))
	cfg.Root = append(cfg.Root, root)
	f := transitionSite(t, first)
	guard := f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
	f.transitionRights(t, []transitionIssuer{first}, first.spec.CRLScope, rights, next.spec.Profile)
	next.register(t, f.store)
	f.transitionRights(t, []transitionIssuer{first, next}, next.spec.CRLScope, rights, first.spec.Profile, next.spec.Profile)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	var point atomic.Value
	point.Store(racut.Point(""))
	var calls, signatures, cuts atomic.Int64
	handler := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/rekey") {
			handler.ServeHTTP(w, r)
			return
		}
		calls.Add(1)
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		ctx = racut.With(ctx, func(at racut.Point) error {
			if at == racut.NativeSigned {
				signatures.Add(1)
			}
			if point.Load().(racut.Point) == at {
				cuts.Add(1)
				cancel()
				return ctx.Err()
			}
			return nil
		})
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	ctx := t.Context()
	a := migrationGroup("alpha", first, next, first.spec.Profile, next.spec.Profile)
	b := migrationGroup("beta", first, next, first.spec.Profile, next.spec.Profile)
	bad := migrationGroup("incompatible", first, first, first.spec.Profile, first.spec.Profile)
	remedy := migrationGroup("remedy", first, next, first.spec.Profile, next.spec.Profile)
	remedy.Policy.ReturnToOriginOnCompliantRekey = true
	remedy.Policy.Windows[0] = decision.Window{ID: "no-issue", Operation: decision.Issue}
	remedy.Policy.Windows[1] = decision.Window{ID: "no-renew", Operation: decision.Renew}
	h, c, err := f.store.CertificateGroups()
	require.NoError(t, err)
	c.Groups = append(c.Groups, a, b, bad, remedy)
	applyGroupChange(t, f.store, guard, registry.PopulationDraft{Action: "configure", Base: h, Catalog: c})
	key := transitionKey(t, false)
	issue := func(g registry.CertificateGroup) observedLeaf {
		t.Helper()
		return client.issueInGroup(t, "same.example", key, uuid.Nil, g.Name, 201)
	}
	left, right, wrong, after, before := issue(a), issue(b), issue(bad), issue(b), issue(b)
	client.issueInGroup(t, "same.example", key, uuid.Nil, remedy.Name, 403)

	move := func(fps []registry.Digest) {
		t.Helper()
		h, c, err := f.store.CertificateGroups()
		require.NoError(t, err)
		applyGroupChange(t, f.store, guard, registry.PopulationDraft{Action: "move", Base: h, Catalog: c, Target: remedy.ID, Fingerprints: fps})
	}
	move([]registry.Digest{sha256.Sum256(left.cert.Raw)})
	h, _, err = f.store.CertificateGroups()
	require.NoError(t, err)
	matcher, err := decision.CompileSelection(decision.SelectionFilter{Expression: `(group = "beta" OR group = "incompatible") AND family = "ECDSA"`}, f.store.PopulationTime())
	require.NoError(t, err)
	var selected []registry.Digest
	require.NoError(t, f.store.WalkInventory(ctx, h, func(m registry.CertificateMembership, row decision.InventoryRow) error {
		ok, err := matcher.Match(row)
		if ok {
			selected = append(selected, m.Fingerprint)
		}
		return err
	}))
	report, err := matcher.Finish()
	require.NoError(t, err)
	require.Equal(t, 4, report.Matched)
	move(selected)

	rekey := func(old observedLeaf, want int) observedLeaf {
		t.Helper()
		prior := calls.Load()
		out := client.holder(t, old, key).successor(t, "rekey", successorBody(t, transitionKey(t, true)), nil, want)
		require.Equal(t, prior+1, calls.Load())
		return out
	}
	rekey(wrong, 403)
	require.Zero(t, signatures.Load())
	wrong.membership(t, f.store, bad.ID, remedy.ID, bad.ID)
	var successors []observedLeaf
	for _, tc := range []struct {
		old    observedLeaf
		origin uuid.UUID
	}{{left, a.ID}, {right, b.ID}} {
		client.holder(t, tc.old, key).successor(t, "renew", nil, nil, 403)
		out := rekey(tc.old, 201)
		out.receipt(t, f.store, next)
		out.membership(t, f.store, tc.origin, tc.origin, tc.origin)
		m, err := f.store.Membership(sha256.Sum256(out.cert.Raw))
		require.NoError(t, err)
		require.NotNil(t, m.Decisions)
		require.NotNil(t, m.Decisions.Destination)
		require.Equal(t, remedy.ID.String(), m.Decisions.Current.Group)
		require.Equal(t, tc.origin.String(), m.Decisions.Destination.Group)
		for _, d := range []decision.PopulationDecision{m.Decisions.Current, *m.Decisions.Destination} {
			require.True(t, d.Allowed())
			require.Equal(t, decision.Rekey, d.Operation)
			require.Equal(t, next.spec.Profile, d.Subject)
			require.Equal(t, [16]byte(next.spec.Path.Generation), d.Generation)
			require.True(t, d.NotAfter.Equal(out.cert.NotAfter))
		}
		out.check(t, client, next, first, false)
		tc.old.membership(t, f.store, tc.origin, remedy.ID, tc.origin)
		tc.old.check(t, client, first, next, false)
		successors = append(successors, out)
		t.Logf("origin=%s old=%x current=%s successor=%x returned=%s", tc.origin, sha256.Sum256(tc.old.cert.Raw), remedy.ID, sha256.Sum256(out.cert.Raw), tc.origin)
	}
	require.Equal(t, int64(2), signatures.Load())
	// A compliant successor does not remove the exposure of a predecessor.
	// All five P-256 leaves remain visible. Only revocation changes status.
	checkExposure := func(valid int) {
		t.Helper()
		head, c, err := f.store.CertificateGroups()
		require.NoError(t, err)
		report, err := decision.NewProfileExposureReport(f.store.PopulationTime(), first.spec.Profile)
		require.NoError(t, err)
		for _, group := range c.Groups {
			require.NoError(t, report.ObserveGroup(group.ID.String(), c.Rules(group)))
		}
		require.NoError(t, f.store.WalkInventory(ctx, head, func(_ registry.CertificateMembership, row decision.InventoryRow) error {
			return report.Add(row)
		}))
		summary := report.Result(true)
		require.True(t, summary.Complete)
		require.Equal(t, 7, summary.Total)
		require.Equal(t, 5, summary.Exposed)
		require.Equal(t, valid, summary.ValidExposed)
		rows, err := report.Page(0, 10)
		require.NoError(t, err)
		want := map[string]string{}
		for _, old := range []observedLeaf{left, right, wrong, after, before} {
			status := "valid"
			if valid == 3 && (old.id == left.id || old.id == right.id) {
				status = "revoked"
			}
			want[fmt.Sprintf("%x", sha256.Sum256(old.cert.Raw))] = status
		}
		require.Len(t, rows, len(want))
		for _, row := range rows {
			require.Equal(t, remedy.ID.String(), row.Group)
			require.Equal(t, want[row.Thumbprint], row.Status)
			delete(want, row.Thumbprint)
		}
		require.Empty(t, want)
		t.Logf("issued=%d returned=%d exposed=%d validExposed=%d revoked=%d",
			summary.Total, len(successors), summary.Exposed, summary.ValidExposed, summary.ByStatus["revoked"])
	}
	checkExposure(5)
	client.revoke(t, left)
	client.revoke(t, right)
	require.NoError(t, instance.auth.ScopedLists().Publish(ctx, first.spec.CRLScope))
	list, err := x509.ParseRevocationList(client.readList(t, first))
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(first.cert))
	var serials []string
	for _, entry := range list.RevokedCertificateEntries {
		serials = append(serials, entry.SerialNumber.String())
	}
	require.ElementsMatch(t, []string{left.cert.SerialNumber.String(), right.cert.SerialNumber.String()}, serials)
	checkExposure(3)
	for _, l := range successors {
		l.check(t, client, next, first, false)
	}
	for _, tc := range []struct {
		cut racut.Point
		old observedLeaf
	}{{racut.NativeIssued, after}, {racut.NativeSigned, before}} {
		point.Store(tc.cut)
		n, k := signatures.Load(), cuts.Load()
		id := rekey(tc.old, 503).id
		require.Equal(t, n+1, signatures.Load())
		require.Equal(t, k+1, cuts.Load())
		obs, err := guard.Observe(f.store, id)
		require.NoError(t, err)
		ids, _, err := f.store.Entries(registry.ByPredecessor(tc.old.id), 0, 10)
		require.NoError(t, err)
		require.Equal(t, []uuid.UUID{id}, ids)
		result, err := f.store.Receipt(id)
		if tc.cut == racut.NativeIssued {
			require.NoError(t, err)
			require.Equal(t, registry.EffectIssued, obs.State)
			require.Equal(t, registry.DeliveryPending, obs.Delivery)
			leaf, err := x509.ParseCertificate(result.Leaf)
			require.NoError(t, err)
			require.NoError(t, leaf.CheckSignatureFrom(next.cert))
			observedLeaf{id: id, cert: leaf}.membership(t, f.store, b.ID, b.ID, b.ID)
		} else {
			require.ErrorIs(t, err, registry.ErrMissing)
			require.Equal(t, registry.EffectUncertain, obs.State)
		}
		tc.old.membership(t, f.store, b.ID, remedy.ID, b.ID)
		t.Logf("boundary=%s observed=%s signatures=1 posts=1", tc.cut, obs.State)
	}
}
