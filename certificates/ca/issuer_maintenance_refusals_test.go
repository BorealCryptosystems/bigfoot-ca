// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// The only injected fault is cancellation of an actual local readback after
// the real signer has produced and durably staged its DER.
func (f issuerMaintenanceFixture) stageUnconfirmed(t *testing.T) {
	t.Helper()
	owned := &LocalIssuerService{document: f.service}
	var err error
	owned.store, err = registry.Open(f.service.RegistryDirectory, f.service.RegistryConfiguration)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	plan, err := f.cfg.ConfiguredIssuerPlan()
	require.NoError(t, err)
	sources, clearSecrets, err := owned.openSources(t.Context(), owned.store, f.service, plan.Spec())
	defer clearSecrets()
	require.NoError(t, err)
	catalog, err := plan.Prepare(owned.store, sources, []identity.PublicKey{}, time.Now().UTC())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, catalog.Close()) })
	guard, err := registry.NewGuard([]*registry.Store{owned.store}, 300*time.Second, 32)
	require.NoError(t, err)
	service, err := NewIssuerService(f.cfg, owned.store, guard, time.Hour)
	require.NoError(t, err)
	owned.service = service
	var actual authority.ReadList
	lists, err := authority.NewScopedLists(owned.store, guard, catalog,
		f.doc.Policies.Publication, f.doc.Policies.Revocation, time.Hour,
		func(ctx context.Context, location string) ([]byte, error) {
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			return actual(cancelled, location)
		})
	require.NoError(t, err)
	_, status := f.stateWhileOpen(t, owned.store)
	actual, err = service.bind(lists, append([]string{status.Policy.IDP}, status.Policy.Aliases...))
	require.NoError(t, err)
	err = lists.Publish(t.Context(), f.scope)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.NoError(t, catalog.Close())
	require.NoError(t, owned.Close())
}

func (f issuerMaintenanceFixture) stateWhileOpen(t *testing.T, store *registry.Store) (registry.Revision, registry.CRLStatus) {
	t.Helper()
	head, err := store.CurrentRevision()
	require.NoError(t, err)
	status, err := store.CRLStatus(f.scope)
	require.NoError(t, err)
	return head, status
}

func TestIssuerMaintenanceRetainedDER(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := maintenanceSetup(t, engine, "local")
			f.stageUnconfirmed(t)
			head, before := f.state(t)
			require.NotNil(t, before.Pending)
			require.NotZero(t, before.Staged)
			opened, err := LoadIssuerService(t.Context(), f.cfg, f.runtime)
			require.Error(t, err)
			require.Nil(t, opened)
			_, err = RefreshIssuerCRLs(t.Context(), f.cfg, f.runtime)
			require.NoError(t, err)
			afterHead, after := f.state(t)
			require.Equal(t, head, afterHead)
			require.Nil(t, after.Pending)
			require.Equal(t, before.Pending.Number, after.Published.Number)
			require.Equal(t, before.Reserved, after.Reserved)
			require.Equal(t, before.Staged, after.Published.Fingerprint)
			_, err = RefreshIssuerCRLs(t.Context(), f.cfg, f.runtime)
			require.NoError(t, err)
			_, repeated := f.state(t)
			require.Equal(t, after, repeated)
			binary := os.Getenv("BIGFOOT_CLI_BIN")
			if binary == "" {
				t.Skip("set BIGFOOT_CLI_BIN for retained DER command verification")
			}
			f.stageUnconfirmed(t)
			_, staged := f.state(t)
			require.NoError(t, f.command(t, binary, nil))
			_, observed := f.state(t)
			require.Equal(t, staged.Reserved, observed.Reserved)
			require.Equal(t, staged.Staged, observed.Published.Fingerprint)
			require.Nil(t, observed.Pending)
		})
	}
}

func TestIssuerMaintenanceIncompleteSignatureNotReplayed(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := maintenanceSetup(t, engine, "local")
			store, err := registry.Open(f.service.RegistryDirectory, f.service.RegistryConfiguration)
			require.NoError(t, err)
			owned := &LocalIssuerService{document: f.service, store: store}
			t.Cleanup(func() { require.NoError(t, owned.Close()) })
			plan, err := f.cfg.ConfiguredIssuerPlan()
			require.NoError(t, err)
			sources, clearSecrets, err := owned.openSources(t.Context(), owned.store, f.service, plan.Spec())
			defer clearSecrets()
			require.NoError(t, err)
			catalog, err := plan.Prepare(store, sources, []identity.PublicKey{}, time.Now().UTC())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, catalog.Close()) })
			guard, err := registry.NewGuard([]*registry.Store{store}, 300*time.Second, 32)
			require.NoError(t, err)
			head, status := f.stateWhileOpen(t, store)
			number, err := status.NextNumber()
			require.NoError(t, err)
			reservation := registry.CRLReservation{
				Scope: f.scope, Owner: status.Policy.Owner, Term: status.Term,
				Epoch: store.Epoch(), Revision: head.Number, Producer: uuid.New(),
				Number: number, Sequence: status.Sequence, Decisions: status.Decisions,
				TBSHash: registry.Digest{1},
			}
			provider, err := catalog.ProviderID(status.Policy.Owner.Generation)
			require.NoError(t, err)
			state, err := store.IssuerState(status.Policy.Owner.Generation)
			require.NoError(t, err)
			policy := f.doc.Policies.Publication[0].Policy
			calls := 0
			_, err = guard.SignCRL(t.Context(), store, registry.PublicationAuthorization{
				Reservation: reservation, Provider: provider, Policy: policy,
				Facts: decision.Request{Scope: policy.Scope, Authorized: true,
					Proof: decision.AuthorizedPublication, Intent: decision.PublishCRL,
					State: state, SigningReady: true, SignerKey: decision.Clear},
			}, func() ([]byte, error) {
				// Inject a failed provider boundary after the real guard has
				// reserved the operation. No successful signer is simulated.
				calls++
				return nil, io.ErrClosedPipe
			})
			require.ErrorIs(t, err, registry.ErrUncertain)
			require.Equal(t, 1, calls)
			require.NoError(t, catalog.Close())
			require.NoError(t, owned.Close())
			_, before := f.state(t)
			// The failed attempt consumes its number, but does not replace
			// the still-current published list. Maintenance may prepare a
			// fresh publication, but must not reuse the consumed number.
			require.Nil(t, before.Pending)
			require.Equal(t, number, before.Reserved)
			require.Equal(t, status.Published, before.Published)
			require.NotEqual(t, before.Reserved, before.Published.Number)
			revision, err := RefreshIssuerCRLs(t.Context(), f.cfg, f.runtime)
			require.NoError(t, err)
			require.Equal(t, head, revision)
			afterHead, after := f.state(t)
			require.Equal(t, head, afterHead)
			next, err := before.NextNumber()
			require.NoError(t, err)
			require.Equal(t, next, after.Published.Number)
			require.Equal(t, next, after.Reserved)
			require.Nil(t, after.Pending)
			require.Equal(t, before.Sequence, after.Published.Covered)
			require.Equal(t, before.Policy, after.Policy)
			binary := os.Getenv("BIGFOOT_CLI_BIN")
			if binary == "" {
				t.Skip("set BIGFOOT_CLI_BIN for incomplete signature maintenance verification")
			}
			require.NoError(t, f.command(t, binary, nil))
			_, afterCommand := f.state(t)
			require.Equal(t, after, afterCommand)
		})
	}
}

func TestIssuerMaintenanceDoesNotStage(t *testing.T) {
	f := issuerFileSetupMode(t, "local", true)
	f.doc.PendingRevision = &IssuerPendingRevisionFile{
		Configuration: filepath.Join(t.TempDir(), "absent-ca.json"),
		Manifest:      filepath.Join(t.TempDir(), "absent-manifest.json"),
		Candidate:     hex.EncodeToString(f.doc.Revision.Candidate[:]),
	}
	writeIssuerDocument(t, f.filename, f.doc)
	opened, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.Error(t, err, "normal startup must attempt the explicitly staged revision")
	require.Nil(t, opened)
	revision, err := RefreshIssuerCRLs(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	require.Equal(t, f.doc.Revision, revision)
	require.NoFileExists(t, f.doc.PendingRevision.Configuration)
	require.NoFileExists(t, f.doc.PendingRevision.Manifest)
}

func TestIssuerMaintenanceRefusals(t *testing.T) {
	for _, kind := range []string{"nil-context", "cancelled", "nil-config", "wrong-revision", "unavailable-source", "invalid-file", "busy"} {
		t.Run(kind, func(t *testing.T) {
			f := maintenanceSetup(t, registry.Bolt, "local")
			head, before := f.state(t)
			ctx, cfg, file := t.Context(), f.cfg, f.runtime
			var busy *registry.Store
			switch kind {
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-config":
				cfg = nil
			case "wrong-revision":
				f.service.Revision.Number++
				writeIssuerDocument(t, file, f.service)
			case "unavailable-source":
				f.service.Sources = nil
				writeIssuerDocument(t, file, f.service)
			case "invalid-file":
				file = filepath.Join(t.TempDir(), "invalid.json")
				require.NoError(t, os.WriteFile(file, []byte(`{"revision":{},"revision":{}}`), 0600))
			case "busy":
				var err error
				busy, err = registry.Open(f.service.RegistryDirectory, f.service.RegistryConfiguration)
				require.NoError(t, err)
			}
			revision, err := RefreshIssuerCRLs(ctx, cfg, file)
			require.Error(t, err)
			require.Zero(t, revision)
			if busy != nil {
				require.NoError(t, busy.Close())
			}
			afterHead, after := f.state(t)
			require.Equal(t, head, afterHead)
			require.Equal(t, before, after)
		})
	}
}
