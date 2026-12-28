// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type wireContextProbe struct {
	storage.DB
	reads, updates, legacyReads, legacyUpdates int
	afterRead                                  func(int, []byte) error
	beforeUpdate                               func() error
	afterUpdate                                func() error
}

func (p *wireContextProbe) GetBounded(table, key []byte, limit int) ([]byte, error) {
	p.legacyReads++
	value, err := p.DB.(boundedPointGetter).GetBounded(table, key, limit)
	return p.observeRead(context.Background(), table, value, err)
}

func (p *wireContextProbe) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	value, err := p.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, table, key, limit)
	return p.observeRead(ctx, table, value, err)
}

func (p *wireContextProbe) observeRead(ctx context.Context, table, value []byte, err error) ([]byte, error) {
	p.reads++
	if p.afterRead != nil {
		if injected := p.afterRead(p.reads, table); injected != nil {
			value, err = nil, injected
		}
	}
	return database.FinishContextRead(ctx, value, err)
}

func (p *wireContextProbe) Update(tx *database.Tx) error {
	p.legacyUpdates++
	return p.update(context.Background(), tx, false)
}

func (p *wireContextProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	return p.update(ctx, tx, true)
}

func (p *wireContextProbe) update(ctx context.Context, tx *database.Tx, contextual bool) error {
	p.updates++
	if p.beforeUpdate != nil {
		if err := p.beforeUpdate(); err != nil {
			return database.FinishContextUpdate(ctx, tx, err)
		}
	}
	var err error
	if contextual {
		err = p.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
	} else {
		err = p.DB.Update(tx)
	}
	if err == nil && p.afterUpdate != nil {
		err = p.afterUpdate()
	}
	return database.FinishContextUpdate(ctx, tx, err)
}

type wireStorageFixture struct {
	store                            *DB
	owner                            storage.DB
	challenge                        acme.Challenge
	orderID, provisionerID           string
	tokenTable                       []byte
	originalChallenge, originalAuthz []byte
	claims                           map[string]any
}

func newWireStorageFixture(t *testing.T, owner storage.DB, kind acme.ChallengeType) *wireStorageFixture {
	t.Helper()
	adapter, err := newMigratedACMEStore(t, owner)
	if err != nil {
		t.Fatal(err)
	}
	const provisionerID = "acme/wire-fixture"
	account := &acme.Account{
		Key:           rolloverInteractionKey(t),
		Status:        acme.StatusValid,
		ProvisionerID: provisionerID,
	}
	if err := adapter.CreateAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	user := acme.Identifier{
		Type:  acme.WireUser,
		Value: `{"name":"Test User","domain":"example.test","handle":"wireapp://%40test@example.test"}`,
	}
	device := acme.Identifier{
		Type:  acme.WireDevice,
		Value: `{"name":"device","domain":"example.test","client-id":"wireapp://CzbfFjDOQrenCbDxVmgnFw!594930e9d50bb175@example.test","handle":"wireapp://%40test@example.test"}`,
	}
	selected := user
	if kind == acme.WIREDPOP01 {
		selected = device
	}
	challenge := &acme.Challenge{
		AccountID: account.ID,
		Type:      kind,
		Status:    acme.StatusPending,
		Value:     selected.Value,
		Token:     "public-storage-fixture",
	}
	if err := adapter.CreateChallenge(t.Context(), challenge); err != nil {
		t.Fatal(err)
	}
	authorization := &acme.Authorization{
		AccountID:  account.ID,
		Status:     acme.StatusPending,
		Identifier: selected,
		Challenges: []*acme.Challenge{challenge},
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	if err := adapter.CreateAuthorization(t.Context(), authorization); err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		AccountID:        account.ID,
		ProvisionerID:    provisionerID,
		Status:           acme.StatusPending,
		ExpiresAt:        time.Now().UTC().Add(time.Hour),
		Identifiers:      []acme.Identifier{user, device},
		AuthorizationIDs: []string{authorization.ID},
	}
	if err := adapter.CreateOrder(t.Context(), order); err != nil {
		t.Fatal(err)
	}
	challenge.AuthorizationID = authorization.ID
	challenge.Status = acme.StatusValid
	challenge.ValidatedAt = time.Now().UTC().Format(time.RFC3339)
	fixture := &wireStorageFixture{
		store:         adapter,
		owner:         owner,
		challenge:     *challenge,
		orderID:       order.ID,
		provisionerID: provisionerID,
		tokenTable:    wireOidcTokenTable,
		claims: map[string]any{
			"sub":   "synthetic-storage-subject",
			"scope": "fixture",
		},
	}
	if kind == acme.WIREDPOP01 {
		fixture.tokenTable = wireDpopTokenTable
	}
	fixture.originalChallenge, err = owner.Get(challengeTable, []byte(challenge.ID))
	if err != nil {
		t.Fatal(err)
	}
	fixture.originalAuthz, err = owner.Get(authzTable, []byte(authorization.ID))
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *wireStorageFixture) reset(t *testing.T) {
	t.Helper()
	f.store.db = f.owner
	if err := f.owner.Set(challengeTable, []byte(f.challenge.ID), f.originalChallenge); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.Set(authzTable, []byte(f.challenge.AuthorizationID), f.originalAuthz); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.Del(f.tokenTable, []byte(f.orderID)); err != nil {
		t.Fatal(err)
	}
}

func (f *wireStorageFixture) assertResult(t *testing.T, committed bool) {
	t.Helper()
	fresh, err := New(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fresh.GetChallenge(t.Context(), f.challenge.ID, f.challenge.AuthorizationID)
	if err != nil {
		t.Fatal(err)
	}
	if committed {
		if got.Status != acme.StatusValid || got.ValidatedAt != f.challenge.ValidatedAt {
			t.Fatal("durable challenge differs")
		}
		var claims map[string]any
		if f.challenge.Type == acme.WIREOIDC01 {
			claims, err = fresh.GetOidcToken(t.Context(), f.orderID)
		} else {
			claims, err = fresh.GetDpopToken(t.Context(), f.orderID)
		}
		if err != nil || !reflect.DeepEqual(claims, f.claims) {
			t.Fatalf("durable claims differ: %v", err)
		}
	} else {
		wire, err := f.owner.Get(challengeTable, []byte(f.challenge.ID))
		if err != nil || !bytes.Equal(wire, f.originalChallenge) {
			t.Fatalf("failed completion changed challenge: %v", err)
		}
		if _, err := f.owner.Get(f.tokenTable, []byte(f.orderID)); !storage.IsErrNotFound(err) {
			t.Fatalf("failed completion wrote claims: %v", err)
		}
	}
}

func (f *wireStorageFixture) conflict(t *testing.T) error {
	t.Helper()
	var authorization dbAuthz
	if err := json.Unmarshal(f.originalAuthz, &authorization); err != nil {
		return err
	}
	authorization.Status = acme.StatusDeactivated
	wire, err := json.Marshal(&authorization)
	if err != nil {
		return err
	}
	return f.owner.Set(authzTable, []byte(f.challenge.AuthorizationID), wire)
}

var errWireInjectedWrite = errors.New("injected Wire write result lost")
var errWireInjectedRead = errors.New("injected Wire observation failure")
