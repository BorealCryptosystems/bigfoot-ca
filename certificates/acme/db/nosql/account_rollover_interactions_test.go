package nosql

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	storage "github.com/smallstep/nosql"
)

func openRolloverInteractionStore(t *testing.T, driver string) (*DB, storage.DB) {
	t.Helper()
	store, err := storage.New(driver, filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close %s: %v", driver, err)
		}
	})
	db, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	return db, store
}

func rolloverInteractionKey(t *testing.T) *jose.JSONWebKey {
	t.Helper()
	private, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public()
	return &public
}

func rolloverInteractionID(t *testing.T, key *jose.JSONWebKey) string {
	t.Helper()
	id, err := acme.KeyToID(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCreateAccountOccupiedEmptyIndexBBolt(t *testing.T) {
	testCreateAccountOccupiedEmptyIndex(t, "bbolt")
}

func testCreateAccountOccupiedEmptyIndex(t *testing.T, driver string) {
	db, store := openRolloverInteractionStore(t, driver)
	ctx := context.Background()
	key := rolloverInteractionKey(t)
	id := rolloverInteractionID(t, key)
	if err := store.Set(accountByKeyIDTable, []byte(id), []byte{}); err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{Status: acme.StatusValid, Key: key}
	if err := db.CreateAccount(ctx, account); err == nil {
		t.Fatal("created account over occupied empty index")
	}
	value, err := store.Get(accountByKeyIDTable, []byte(id))
	if err != nil || len(value) != 0 {
		t.Fatalf("empty index changed: value length %d, error %v", len(value), err)
	}
	if account.ID != "" {
		if _, err := db.GetAccount(ctx, account.ID); !acme.IsErrNotFound(err) {
			t.Fatalf("refused account was stored: %v", err)
		}
	}
}

func TestAccountKeyRolloverInconsistentIndexesBBolt(t *testing.T) {
	testAccountKeyRolloverInconsistentIndexes(t, "bbolt")
}

func testAccountKeyRolloverInconsistentIndexes(t *testing.T, driver string) {
	for _, corruptOld := range []bool{true, false} {
		name := "new-index"
		if corruptOld {
			name = "old-index"
		}
		t.Run(name, func(t *testing.T) {
			db, store := openRolloverInteractionStore(t, driver)
			ctx := context.Background()
			oldKey, newKey := rolloverInteractionKey(t), rolloverInteractionKey(t)
			account := &acme.Account{Status: acme.StatusValid, Key: oldKey}
			if err := db.CreateAccount(ctx, account); err != nil {
				t.Fatal(err)
			}
			oldID := rolloverInteractionID(t, oldKey)
			newID := rolloverInteractionID(t, newKey)
			indexID := newID
			if corruptOld {
				indexID = oldID
			}
			if err := store.Set(accountByKeyIDTable, []byte(indexID), []byte("other-account")); err != nil {
				t.Fatal(err)
			}
			if err := db.UpdateAccountKey(ctx, account.ID, oldKey, newKey); err == nil {
				t.Fatal("rollover accepted inconsistent index")
			}
			current, err := db.GetAccount(ctx, account.ID)
			if err != nil || rolloverInteractionID(t, current.Key) != oldID {
				t.Fatalf("account changed after refusal: %v", err)
			}
			value, err := store.Get(accountByKeyIDTable, []byte(indexID))
			if err != nil || string(value) != "other-account" {
				t.Fatalf("inconsistent index was overwritten: %v", err)
			}
		})
	}
}

func TestAccountCreateAndRolloverConcurrentBBolt(t *testing.T) {
	testAccountCreateAndRolloverConcurrent(t, "bbolt")
}

func testAccountCreateAndRolloverConcurrent(t *testing.T, driver string) {
	db, store := openRolloverInteractionStore(t, driver)
	ctx := context.Background()
	for attempt := 0; attempt < 12; attempt++ {
		oldKey, sharedKey := rolloverInteractionKey(t), rolloverInteractionKey(t)
		oldAccount := &acme.Account{Status: acme.StatusValid, Key: oldKey}
		if err := db.CreateAccount(ctx, oldAccount); err != nil {
			t.Fatal(err)
		}
		newAccount := &acme.Account{Status: acme.StatusValid, Key: sharedKey}
		start := make(chan struct{})
		results := make(chan error, 2)
		var group sync.WaitGroup
		group.Add(2)
		go func() {
			defer group.Done()
			<-start
			results <- db.CreateAccount(ctx, newAccount)
		}()
		go func() {
			defer group.Done()
			<-start
			results <- db.UpdateAccountKey(ctx, oldAccount.ID, oldKey, sharedKey)
		}()
		close(start)
		group.Wait()
		close(results)
		successes := 0
		for err := range results {
			if err == nil {
				successes++
			}
		}
		if successes != 1 {
			t.Fatalf("attempt %d: successful writers = %d, want 1", attempt, successes)
		}
		sharedID := rolloverInteractionID(t, sharedKey)
		indexed, err := store.Get(accountByKeyIDTable, []byte(sharedID))
		if err != nil {
			t.Fatal(err)
		}
		active, err := db.GetAccountByKeyID(ctx, sharedID)
		if err != nil || string(indexed) != active.ID {
			t.Fatalf("attempt %d: shared index is inconsistent: %v", attempt, err)
		}
		if active.ID != oldAccount.ID && active.ID != newAccount.ID {
			t.Fatalf("attempt %d: unexpected account owns key", attempt)
		}
		oldID := rolloverInteractionID(t, oldKey)
		if active.ID == oldAccount.ID {
			if _, err := store.Get(accountByKeyIDTable, []byte(oldID)); !storage.IsErrNotFound(err) {
				t.Fatalf("attempt %d: old index remained after rollover: %v", attempt, err)
			}
		} else if _, err := db.GetAccountByKeyID(ctx, oldID); err != nil {
			t.Fatalf("attempt %d: old account lost its key: %v", attempt, err)
		}
	}
}

func TestAccountUpdateAndRolloverConcurrentBBolt(t *testing.T) {
	testAccountUpdateAndRolloverConcurrent(t, "bbolt")
}

func testAccountUpdateAndRolloverConcurrent(t *testing.T, driver string) {
	db, store := openRolloverInteractionStore(t, driver)
	ctx := context.Background()
	for attempt := 0; attempt < 12; attempt++ {
		oldKey, newKey := rolloverInteractionKey(t), rolloverInteractionKey(t)
		account := &acme.Account{Status: acme.StatusValid, Key: oldKey}
		if err := db.CreateAccount(ctx, account); err != nil {
			t.Fatal(err)
		}
		updated := *account
		updated.Contact = []string{"mailto:updated@example.test"}
		start := make(chan struct{})
		results := make(chan error, 2)
		var group sync.WaitGroup
		group.Add(2)
		go func() {
			defer group.Done()
			<-start
			results <- db.UpdateAccount(ctx, &updated)
		}()
		go func() {
			defer group.Done()
			<-start
			results <- db.UpdateAccountKey(ctx, account.ID, oldKey, newKey)
		}()
		close(start)
		group.Wait()
		close(results)
		for err := range results {
			if err != nil {
				t.Fatalf("attempt %d: serialized writer failed: %v", attempt, err)
			}
		}
		current, err := db.GetAccount(ctx, account.ID)
		if err != nil || len(current.Contact) != 1 || current.Contact[0] != updated.Contact[0] {
			t.Fatalf("attempt %d: contact update lost: %v", attempt, err)
		}
		oldID := rolloverInteractionID(t, oldKey)
		newID := rolloverInteractionID(t, newKey)
		if rolloverInteractionID(t, current.Key) != newID {
			t.Fatalf("attempt %d: rollover lost", attempt)
		}
		if _, err := store.Get(accountByKeyIDTable, []byte(oldID)); !storage.IsErrNotFound(err) {
			t.Fatalf("attempt %d: old index remains: %v", attempt, err)
		}
		if active, err := db.GetAccountByKeyID(ctx, newID); err != nil || active.ID != account.ID {
			t.Fatalf("attempt %d: new key cannot open account: %v", attempt, err)
		}
	}
}

func TestAccountRolloverEmbedded(t *testing.T) {
	for _, engine := range []string{"badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			testAccountKeyRollover(t, engine)
			testAccountCreateAndRolloverConcurrent(t, engine)
			testAccountUpdateAndRolloverConcurrent(t, engine)
			testAccountKeyRolloverInconsistentIndexes(t, engine)
			testAccountKeyRolloverMidwayFailure(t, engine)
			testAccountKeyRolloverReportedAfterCommit(t, engine)
		})
	}
}
