package nosql

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	nosqlDB "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type transactionReportedAfterCommit struct {
	nosqlDB.DB
}

type transactionBeforeCommitFailure struct {
	nosqlDB.DB
}

type transactionMidwayFailure struct {
	nosqlDB.DB
}

func (f *transactionBeforeCommitFailure) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return f.DB.(boundedPointGetter).GetBounded(bucket, key, limit)
}

func (f *transactionReportedAfterCommit) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return f.DB.(boundedPointGetter).GetBounded(bucket, key, limit)
}

func (f *transactionMidwayFailure) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return f.DB.(boundedPointGetter).GetBounded(bucket, key, limit)
}

func (f *transactionBeforeCommitFailure) ListPage(bucket, after []byte, limit, valueLimit int) ([]*database.Entry, error) {
	return f.DB.(boundedStorePager).ListPage(bucket, after, limit, valueLimit)
}

func (f *transactionReportedAfterCommit) ListPage(bucket, after []byte, limit, valueLimit int) ([]*database.Entry, error) {
	return f.DB.(boundedStorePager).ListPage(bucket, after, limit, valueLimit)
}

func (f *transactionBeforeCommitFailure) Update(_ *database.Tx) error {
	return errors.New("injected failure before transaction commit")
}

func (f *transactionMidwayFailure) Update(tx *database.Tx) error {
	operations := make([]*database.TxEntry, 0, len(tx.Operations)+1)
	operations = append(operations, tx.Operations[0])
	operations = append(operations, &database.TxEntry{
		Bucket: accountTable,
		Key:    []byte("rollback-check"),
		Value:  []byte("expected-present-value"),
		Cmd:    database.CmpOrRollback,
	})
	operations = append(operations, tx.Operations[1:]...)
	return f.DB.Update(&database.Tx{Operations: operations})
}

func (f *transactionReportedAfterCommit) Update(tx *database.Tx) error {
	if err := f.DB.Update(tx); err != nil {
		return err
	}
	return errors.New("injected failure reported after transaction commit")
}

func TestAccountKeyRolloverBBolt(t *testing.T) {
	testAccountKeyRollover(t, "bbolt")
}

func testAccountKeyRollover(t *testing.T, driver string) {
	algorithms := []string{jose.ES256}
	if mldsa.Supported {
		algorithms = append(algorithms, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87)
	}
	for _, algorithm := range algorithms {
		t.Run(algorithm, func(t *testing.T) {
			ctx := context.Background()
			store, err := nosqlDB.New(driver, filepath.Join(t.TempDir(), "acme.db"))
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
			makeKey := func() *jose.JSONWebKey {
				var key *jose.JSONWebKey
				var err error
				if algorithm == jose.ES256 {
					key, err = jose.GenerateJWK("EC", "P-256", algorithm, "sig", "", 0)
				} else {
					key, err = jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				public := key.Public()
				return &public
			}
			oldKey, newKey, otherKey := makeKey(), makeKey(), makeKey()
			account := &acme.Account{
				Status:          acme.StatusValid,
				Key:             oldKey,
				ProvisionerName: "acme",
			}
			if err := db.CreateAccount(ctx, account); err != nil {
				t.Fatal(err)
			}
			oldID, _ := acme.KeyToID(oldKey)
			newID, _ := acme.KeyToID(newKey)
			if err := db.UpdateAccountKey(ctx, account.ID, oldKey, newKey); err != nil {
				t.Fatal(err)
			}
			if _, err := db.GetAccountByKeyID(ctx, oldID); !acme.IsErrNotFound(err) {
				t.Fatalf("old key still resolves after rollover: %v", err)
			}
			if _, err := store.Get(accountByKeyIDTable, []byte(oldID)); !nosqlDB.IsErrNotFound(err) {
				t.Fatalf("old index persists after rollover: %v", err)
			}
			got, err := db.GetAccountByKeyID(ctx, newID)
			if err != nil || got.ID != account.ID || got.ProvisionerName != account.ProvisionerName {
				t.Fatalf("new key does not resolve to same account: %v", err)
			}
			if err := db.UpdateAccountKey(ctx, account.ID, oldKey, otherKey); !errors.Is(err, acme.ErrAccountKeyChanged) {
				t.Fatalf("stale old key changed account again or returned wrong error: %v", err)
			}
			if err := db.UpdateAccountKey(ctx, account.ID, newKey, newKey); err == nil {
				t.Fatal("same-key rollover accepted")
			}
			otherAccount := &acme.Account{
				Status:          acme.StatusValid,
				Key:             otherKey,
				ProvisionerName: "acme",
				LocationPrefix:  "https://ca.example.test/acme/acct/",
			}
			if err := db.CreateAccount(ctx, otherAccount); err != nil {
				t.Fatal(err)
			}
			var conflict *acme.AccountKeyConflictError
			if err := db.UpdateAccountKey(ctx, account.ID, newKey, otherKey); !errors.As(err, &conflict) ||
				conflict.AccountID != otherAccount.ID || conflict.Location != otherAccount.GetLocation() {
				t.Fatalf("key conflict returned wrong result: %v", err)
			}
		})
	}
}

func TestAccountKeyRolloverReportedAfterCommitBBolt(t *testing.T) {
	testAccountKeyRolloverReportedAfterCommit(t, "bbolt")
}

func TestAccountKeyRolloverBeforeCommitFailureBBolt(t *testing.T) {
	testAccountKeyRolloverBeforeCommitFailure(t, "bbolt")
}

func TestAccountKeyRolloverMidwayFailureBBolt(t *testing.T) {
	testAccountKeyRolloverMidwayFailure(t, "bbolt")
}

func TestAccountKeyRolloverEmptyNewIndexBBolt(t *testing.T) {
	testAccountKeyRolloverEmptyNewIndex(t, "bbolt")
}

func testAccountKeyRolloverEmptyNewIndex(t *testing.T, driver string) {
	ctx := context.Background()
	store, err := nosqlDB.New(driver, filepath.Join(t.TempDir(), "acme.db"))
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
	oldPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, newKey := oldPrivate.Public(), newPrivate.Public()
	account := &acme.Account{Status: acme.StatusValid, Key: &oldKey}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	oldID, _ := acme.KeyToID(&oldKey)
	newID, _ := acme.KeyToID(&newKey)
	if err := store.Set(accountByKeyIDTable, []byte(newID), []byte{}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAccountKey(ctx, account.ID, &oldKey, &newKey); err == nil {
		t.Fatal("empty but occupied new key index was overwritten")
	}
	if _, err := db.GetAccountByKeyID(ctx, oldID); err != nil {
		t.Fatalf("old key lost after occupied-index refusal: %v", err)
	}
	value, err := store.Get(accountByKeyIDTable, []byte(newID))
	if err != nil || len(value) != 0 {
		t.Fatalf("empty index changed by refused rollover: %v", err)
	}
}

func testAccountKeyRolloverMidwayFailure(t *testing.T, driver string) {
	ctx := context.Background()
	store, err := nosqlDB.New(driver, filepath.Join(t.TempDir(), "acme.db"))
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
	oldPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, newKey := oldPrivate.Public(), newPrivate.Public()
	account := &acme.Account{Status: acme.StatusValid, Key: &oldKey}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	oldID, _ := acme.KeyToID(&oldKey)
	newID, _ := acme.KeyToID(&newKey)
	db.db = &transactionMidwayFailure{DB: store}
	if err := db.UpdateAccountKey(ctx, account.ID, &oldKey, &newKey); err == nil {
		t.Fatal("injected operation failure was not reported")
	}
	if _, err := db.GetAccountByKeyID(ctx, oldID); err != nil {
		t.Fatalf("rolled-back transaction lost old key: %v", err)
	}
	if _, err := db.GetAccountByKeyID(ctx, newID); !acme.IsErrNotFound(err) {
		t.Fatalf("rolled-back transaction indexed new key: %v", err)
	}
	db.db = store
	if err := db.UpdateAccountKey(ctx, account.ID, &oldKey, &newKey); err != nil {
		t.Fatalf("new key cannot be used after rollback: %v", err)
	}
}

func testAccountKeyRolloverBeforeCommitFailure(t *testing.T, driver string) {
	ctx := context.Background()
	store, err := nosqlDB.New(driver, filepath.Join(t.TempDir(), "acme.db"))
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
	oldPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, newKey := oldPrivate.Public(), newPrivate.Public()
	account := &acme.Account{Status: acme.StatusValid, Key: &oldKey}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	newID, err := acme.KeyToID(&newKey)
	if err != nil {
		t.Fatal(err)
	}
	db.db = &transactionBeforeCommitFailure{DB: store}
	if err := db.UpdateAccountKey(ctx, account.ID, &oldKey, &newKey); err == nil {
		t.Fatal("injected transaction failure was not reported")
	}
	if _, err := db.GetAccountByKeyID(ctx, newID); !acme.IsErrNotFound(err) {
		t.Fatalf("failed transaction indexed new key: %v", err)
	}
	oldID, _ := acme.KeyToID(&oldKey)
	if _, err := db.GetAccountByKeyID(ctx, oldID); err != nil {
		t.Fatalf("failed transaction lost old key: %v", err)
	}
	db.db = store
	if err := db.UpdateAccountKey(ctx, account.ID, &oldKey, &newKey); err != nil {
		t.Fatalf("new key could not be used after failed transaction: %v", err)
	}
}

func testAccountKeyRolloverReportedAfterCommit(t *testing.T, driver string) {
	ctx := context.Background()
	store, err := nosqlDB.New(driver, filepath.Join(t.TempDir(), "acme.db"))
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
	oldPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	newPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, newKey := oldPrivate.Public(), newPrivate.Public()
	account := &acme.Account{Status: acme.StatusValid, Key: &oldKey}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	oldID, _ := acme.KeyToID(&oldKey)
	newID, _ := acme.KeyToID(&newKey)
	db.db = &transactionReportedAfterCommit{DB: store}
	if err := db.UpdateAccountKey(ctx, account.ID, &oldKey, &newKey); err == nil {
		t.Fatal("injected post-commit failure was not reported")
	}
	if _, err := db.GetAccountByKeyID(ctx, oldID); !acme.IsErrNotFound(err) {
		t.Fatalf("old key still resolves after committed transaction: %v", err)
	}
	current, err := db.GetAccountByKeyID(ctx, newID)
	if err != nil || current.ID != account.ID {
		t.Fatalf("new key was not active after committed transaction: %v", err)
	}
	if _, err := store.Get(accountByKeyIDTable, []byte(oldID)); !nosqlDB.IsErrNotFound(err) {
		t.Fatalf("old index persists after committed transaction: %v", err)
	}
}

// GetBoundedContext exposes the real store's read capability without changing
// this fixture's injected mutation behavior.
func (store *transactionBeforeCommitFailure) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

// GetBoundedContext exposes the real store's read capability without changing
// this fixture's injected mutation behavior.
func (store *transactionReportedAfterCommit) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

// GetBoundedContext exposes the real store's read capability without changing
// this fixture's injected mutation behavior.
func (store *transactionMidwayFailure) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

// UpdateContext retains the explicit fault injected around the real transaction.
func (store *transactionBeforeCommitFailure) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if err := database.PrepareContextUpdate(ctx, tx); err != nil {
		return err
	}
	return database.FinishContextUpdate(ctx, tx, store.Update(tx))
}

// UpdateContext retains the explicit fault injected around the real transaction.
func (store *transactionReportedAfterCommit) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if err := database.PrepareContextUpdate(ctx, tx); err != nil {
		return err
	}
	return database.FinishContextUpdate(ctx, tx, store.Update(tx))
}

// UpdateContext retains the explicit fault injected around the real transaction.
func (store *transactionMidwayFailure) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if err := database.PrepareContextUpdate(ctx, tx); err != nil {
		return err
	}
	return database.FinishContextUpdate(ctx, tx, store.Update(tx))
}
