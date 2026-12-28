// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type popContextProbe struct {
	storage.DB
	reads, writes, legacy int
	beforeRead            func(int) error
	beforeWrite           func() error
	afterWrite            func() error
}

func (p *popContextProbe) GetBounded(table, key []byte, limit int) ([]byte, error) {
	p.legacy++
	return p.GetBoundedContext(context.Background(), table, key, limit)
}
func (p *popContextProbe) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	p.reads++
	if p.beforeRead != nil {
		if err := p.beforeRead(p.reads); err != nil {
			return nil, err
		}
	}
	value, err := p.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, table, key, limit)
	return database.FinishContextRead(ctx, value, err)
}
func (p *popContextProbe) Update(tx *database.Tx) error {
	p.legacy++
	return p.UpdateContext(context.Background(), tx)
}
func (p *popContextProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	p.writes++
	if p.beforeWrite != nil {
		if err := p.beforeWrite(); err != nil {
			return database.FinishContextUpdate(ctx, tx, err)
		}
	}
	err := p.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
	if err == nil && p.afterWrite != nil {
		err = p.afterWrite()
	}
	return database.FinishContextUpdate(ctx, tx, err)
}
func (p *popContextProbe) ServerNow(ctx context.Context) (time.Time, error) {
	return p.DB.(database.ServerClock).ServerNow(ctx)
}

type popContextSnapshot map[string][]*database.Entry

func snapshotPoPContext(t *testing.T, owner storage.DB) popContextSnapshot {
	t.Helper()
	result := make(popContextSnapshot)
	count := 0
	for _, table := range TableNames() {
		entries, err := owner.List(table)
		if err != nil {
			t.Fatal("cannot snapshot isolated fixture")
		}
		count += len(entries)
		if count > 512 {
			t.Fatal("isolated fixture grew beyond its bound")
		}
		result[string(table)] = entries
	}
	return result
}
func (snapshot popContextSnapshot) restore(t *testing.T, owner storage.DB) {
	t.Helper()
	tx := new(database.Tx)
	for _, table := range TableNames() {
		entries, err := owner.List(table)
		if err != nil {
			t.Fatal("cannot inspect isolated fixture")
		}
		if len(entries) > 512 {
			t.Fatal("isolated fixture exceeds cleanup bound")
		}
		for _, entry := range entries {
			tx.Del(table, entry.Key)
		}
		for _, entry := range snapshot[string(table)] {
			tx.Set(table, entry.Key, entry.Value)
		}
	}
	if err := owner.Update(tx); err != nil {
		t.Fatal("cannot restore isolated fixture")
	}
}

type popContextFixture struct {
	adapter       *DB
	owner         storage.DB
	account       *acme.Account
	order         *acme.Order
	authorization *acme.Authorization
	proof         []byte
	initial       popContextSnapshot
}

func newPoPContextFixture(t *testing.T, adapter *DB, owner storage.DB) *popContextFixture {
	t.Helper()
	return newPoPContextFixtureWithExpiry(t, adapter, owner, time.Now().UTC().Add(time.Hour))
}

func newPoPContextFixtureWithExpiry(t *testing.T, adapter *DB, owner storage.DB, expires time.Time) *popContextFixture {
	t.Helper()
	original := snapshotPoPContext(t, owner)
	t.Cleanup(func() {
		adapter.db = owner
		original.restore(t, owner)
	})
	if err := adapter.SetPoPSQLConflictRetries(2); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ConfigurePoP(1, 1, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReconcilePoP(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{
		Key:             newPoPAccountKey(t),
		Status:          acme.StatusValid,
		ProvisionerID:   "provisioner",
		ProvisionerName: "provisioner",
	}
	if err := adapter.CreateAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	private, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer private.Destroy()
	public, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(public)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"identifiers":[{"type":"dns","value":"context.example.test"},{"type":"pop","value":""}]}`)
	challenge, err := popkem.NewChallenge(public, payload)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := popkem.ClientProof(private, challenge.Ciphertext, payload)
	if err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		AccountID:     account.ID,
		ProvisionerID: account.ProvisionerID,
		Status:        acme.StatusPending,
		Identifiers: []acme.Identifier{
			{Type: acme.DNS, Value: "context.example.test"},
			{Type: acme.PoP},
		},
		ExpiresAt: expires,
		PoP: &acme.PoPOrderBinding{
			AccountKeyID:         poPKeyID(t, account.Key),
			AccountKeyGeneration: account.KeyGeneration,
			SubjectSPKI:          spki,
			Profile:              mlkem.MLKEM512,
			ProvisionerName:      "provisioner",
			OrderPayload:         sha256.Sum256(payload),
		},
	}
	authorizations := []*acme.Authorization{
		{
			AccountID:  account.ID,
			Status:     acme.StatusPending,
			Identifier: order.Identifiers[0],
			ExpiresAt:  expires,
			Challenges: []*acme.Challenge{{
				AccountID: account.ID,
				Type:      acme.DNS01,
				Status:    acme.StatusPending,
			}},
		},
		{
			AccountID:  account.ID,
			Status:     acme.StatusPending,
			Identifier: order.Identifiers[1],
			ExpiresAt:  expires,
			Challenges: []*acme.Challenge{{
				AccountID:           account.ID,
				Type:                acme.POP01,
				Status:              acme.StatusPending,
				Key:                 base64.RawURLEncoding.EncodeToString(spki),
				ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(challenge.Ciphertext),
			}},
		},
	}
	if err := adapter.CreatePoPOrder(t.Context(), order, authorizations, challenge.Verifier); err != nil {
		t.Fatal(err)
	}
	return &popContextFixture{
		adapter:       adapter,
		owner:         owner,
		account:       account,
		order:         order,
		authorization: authorizations[1],
		proof:         proof,
		initial:       snapshotPoPContext(t, owner),
	}
}
func (f *popContextFixture) reset(t *testing.T) {
	t.Helper()
	f.adapter.db = f.owner
	f.initial.restore(t, f.owner)
	f.adapter.popReady = true
	f.adapter.clearPoPSQLGeneration()
}
func (f *popContextFixture) invoke(ctx context.Context, proof []byte, account *acme.Account) (*acme.Challenge, error) {
	return f.adapter.VerifyPoPChallenge(ctx, account, f.authorization.ID, f.authorization.Challenges[0].ID, proof)
}
func (f *popContextFixture) verifyState(t *testing.T, consumed, bad bool) {
	t.Helper()
	observer := &DB{
		db:            f.owner,
		popCapacity:   f.adapter.popCapacity,
		popOrderBytes: f.adapter.popOrderBytes,
	}
	challenge, err := observer.getPoPDBChallenge(t.Context(), f.authorization.Challenges[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := observer.getPoPDBAuthz(t.Context(), f.authorization.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := acme.StatusPending
	if consumed {
		want = acme.StatusValid
		if bad {
			want = acme.StatusInvalid
		}
	}
	if challenge.Status != want || authorization.Status != want {
		t.Fatal("challenge/authorization transition is partial")
	}
	if consumed != (len(challenge.PoPVerifier) == 0) {
		t.Fatal("verifier consumption changed")
	}
	index, err := observer.readPoPCapacityIndex()
	if err != nil {
		t.Fatal(err)
	}
	_, active := index.Members[f.order.ID]
	if active == (consumed && bad) {
		t.Fatal("capacity index disagrees with terminal outcome")
	}
	_, err = f.owner.Get(popActiveTable, popSlotKey(0))
	if consumed && bad {
		if !storage.IsErrNotFound(err) {
			t.Fatal("terminal order retained active slot")
		}
	} else if err != nil {
		t.Fatal("live order lost active slot")
	}
}
