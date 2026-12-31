// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/stretchr/testify/require"
)

// This reuses the configured CA, real mTLS family peers and public API path.
// Only the physical nosql stores differ; no business service is substituted.
func TestCAMTCSharedFamilyFromConfiguration(t *testing.T) {
	for _, backend := range []struct{ name, prefix string }{
		{"postgresql", "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{"mysql", "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("requires isolated real shared nosql stores")
			}
			x := newMTCFamilyConfigurationMode(t, "bbolt", true)
			prepareMTCSharedFamily(t, x, backend.name, backend.prefix)
			exerciseMTCFamilyConfiguredCA(t, x, backend.name, true)
		})
	}
}

func prepareMTCSharedFamily(t *testing.T, x *mtcFamilyConfigurationFixture, driver, prefix string) {
	t.Helper()
	required := func(name string) string {
		value := os.Getenv(prefix + name)
		require.NotEmpty(t, value, "missing integration setting %s", name)
		return value
	}
	configFor := func(dsn, name string) *db.Config {
		return &db.Config{Type: driver, DataSource: required(dsn), Database: required(name), SQLOperationTimeout: "300s"}
	}
	initializers := []*db.Config{configFor("INIT_DSN", "DATABASE"), configFor("VIEW_DSN", "VIEW_DATABASE")}
	x.config.DB = configFor("RUNTIME_DSN", "DATABASE")
	x.config.MTC.ViewStore = configFor("VIEW_RUNTIME_DSN", "VIEW_DATABASE")
	require.Nil(t, x.config.MTC.Lifecycle, "this fixture has no lifecycle generation")
	require.NoError(t, x.config.MTC.ValidateForDatabase(x.config.Address, x.config.DB))
	ctx := t.Context()
	var targets [2][sha256.Size]byte
	for i, cfg := range initializers {
		var err error
		targets[i], err = SQLAuthorityTargetDigest(ctx, cfg)
		require.NoError(t, err)
	}
	require.NotEqual(t, targets[0], targets[1])
	initializer, service := required("INIT_PRINCIPAL"), required("SERVICE_PRINCIPAL")
	require.NoError(t, InitializeEmptyMTCSQLView(ctx, x.config, initializers[1], initializer, service, targets[1], [][sha256.Size]byte{targets[0]}))
	view, err := MTCSQLDomainID(ctx, x.config, "view", initializers[1])
	require.NoError(t, err)
	invalidView := view
	invalidView[6] &= 0x0f // A nonzero domain that does not contain UUIDv4.
	err = InitializeEmptySQLAuthority(ctx, x.config, initializers[0], initializer, service, targets[0], MTCSQLDomainIDs{View: invalidView})
	require.ErrorContains(t, err, "MTC family view domain is invalid")
	// The following real initialization must still see an empty target: the
	// invalid identifier must be rejected before any DDL or pending marker.
	require.NoError(t, InitializeEmptySQLAuthority(ctx, x.config, initializers[0], initializer, service, targets[0], MTCSQLDomainIDs{View: view}))
	// An existing initialized family must never be silently reset.
	require.Error(t, InitializeEmptySQLAuthority(ctx, x.config, initializers[0], initializer, service, targets[0], MTCSQLDomainIDs{View: view}))
	activateRealSQLService(t, ctx, driver, initializers[0], initializers)
	require.NoError(t, x.config.Save(x.configPath))
}

func checkMTCSharedFamilyReadOnlyAfterLeaseLoss(t *testing.T, x *mtcFamilyConfigurationFixture,
	previous, instance *CA, client *ACMEClient, base string, first *acme.Order, leaf, note []byte,
) {
	t.Helper()
	ctx := t.Context()
	_, _, err := previous.mtc.family.current(ctx)
	require.Error(t, err, "a closed owner must not select a new writer")
	current, options, err := instance.mtc.family.current(ctx)
	require.NoError(t, err)
	defer func() { require.NoError(t, current.Close()) }()
	before, err := current.Journal.State()
	require.NoError(t, err)
	template, spki := mtcAppendSubject(t)
	require.Equal(t, uint16(3), options.Runtime.Trust.LogNumber)
	historical, _, err := instance.mtc.family.forNumber(ctx, 1)
	require.NoError(t, err)
	defer func() { require.NoError(t, historical.Close()) }()
	selection, err := ledger.OpenLDPStore(historical.Journal)
	require.NoError(t, err)
	prior, token, err := selection.LDPSelection(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, token)
	effects, err := instance.mtc.family.owner.NewMTCSQLJournalEffectClaimer(authorityRoleTable, prior.State.Origin)
	require.NoError(t, err)
	owner := instance.mtc.family.owner
	// Two preparations have captured the same authenticated envelope.
	// Their distinct selection instants identify the winner, but introduce
	// no signature and no new position. Both use the real SQL owner.
	begin := make(chan struct{})
	type result struct {
		at  time.Time
		err error
	}
	ends := make(chan result, 2)
	instant := time.Now().UTC()
	for i := 0; i < 2; i++ {
		go func(at time.Time, old []byte) {
			<-begin
			ends <- result{at, selection.SelectLDP(ctx, effects, old, prior.State, prior.Note, at, 8)}
		}(instant.Add(-time.Duration(i)*time.Nanosecond), token)
	}
	close(begin)
	winner, other := <-ends, <-ends
	if winner.err != nil {
		winner, other = other, winner
	}
	require.NoError(t, winner.err)
	require.ErrorIs(t, other.err, ledger.ErrConflict)
	visible, updated, err := selection.LDPSelection(ctx)
	require.NoError(t, err)
	require.Equal(t, winner.at, visible.SelectedAt)
	require.Equal(t, prior.State, visible.State)
	require.Equal(t, prior.Note, visible.Note)
	require.Equal(t, prior.Positions, visible.Positions)
	require.NotEqual(t, token, updated)
	token = updated
	// Exercise the exact predicates returned to the publication owner.
	// The successful comparison returns the read result through the
	// additional lease predicate. A stale confirmation exposes nothing.
	authority := effects.(interface {
		PublicationChecks(checkpoint.State) (*database.Tx, error)
	})
	checks, err := authority.PublicationChecks(prior.State)
	require.NoError(t, err)
	require.Len(t, checks.Operations, 2)
	confirmed := checks.Operations[1]
	checks.Get(confirmed.Bucket, confirmed.Key)
	require.NoError(t, owner.UpdateContext(ctx, checks))
	require.Equal(t, confirmed.Value, checks.Operations[2].Result)
	checks.Operations[1].Value = []byte("superseded")
	require.ErrorIs(t, owner.UpdateContext(ctx, checks), database.ErrCompareFailed)
	require.Nil(t, checks.Operations[2].Result)
	checks, err = authority.PublicationChecks(prior.State)
	require.NoError(t, err)
	require.NoError(t, owner.ReleaseSQLAuthorityFence())
	require.ErrorIs(t, owner.UpdateContext(ctx, checks), database.ErrTransactionClosed)
	require.Error(t, selection.SelectLDP(ctx, effects, token, prior.State, prior.Note, time.Now().UTC(), 8))
	require.NoError(t, selection.CheckLDPSelection(token), "lease loss must never change the LDP snapshot")
	code, v3, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.PrefixURL+"/1/ldp?v=3&st=0&ed=1")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code)
	verifyPublishedV3(t, x.public, x.config.MTC.Public.PrefixURL+"/1/", v3)
	require.Error(t, instance.mtc.family.owner.AuthorityFenceHealth())
	_, err = current.Issuer.SubmitContext(ctx, sha256.Sum256([]byte("family stale-owner refusal")), template, spki)
	require.ErrorContains(t, err, "authority lease is closed")
	after, err := current.Journal.State()
	require.NoError(t, err)
	require.Equal(t, before, after)
	status, retained, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.PrefixURL+"/1/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, note, retained)
	status, retained, err = mtcFamilyHTTPRead(x.reader, http.MethodGet, "https://"+x.config.MTC.Distribution.Address+"/1/checkpoint")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, note, retained)
	// ACME POST-as-GET is not a pure read: nonce creation/consumption must
	// remain refused after loss of the writer. Do not bypass anti-replay fencing.
	_, err = client.FetchMTCBundleContext(ctx, base+"/certificate/"+first.CertificateID, 65536)
	require.Error(t, err)
	retainedCertificate, err := instance.acmeDB.GetCertificate(ctx, first.CertificateID)
	require.NoError(t, err)
	require.Equal(t, leaf, retainedCertificate.Leaf.Raw)
}
