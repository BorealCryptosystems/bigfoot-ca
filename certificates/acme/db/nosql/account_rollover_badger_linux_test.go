package nosql

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	storage "github.com/smallstep/nosql"
)

func TestAccountKeyRolloverBadgerV2(t *testing.T) {
	testAccountKeyRollover(t, "badgerv2")
}

func TestAccountKeyRolloverReportedAfterCommitBadgerV2(t *testing.T) {
	testAccountKeyRolloverReportedAfterCommit(t, "badgerv2")
}

func TestAccountKeyRolloverBeforeCommitFailureBadgerV2(t *testing.T) {
	testAccountKeyRolloverBeforeCommitFailure(t, "badgerv2")
}

func TestAccountKeyRolloverMidwayFailureBadgerV2(t *testing.T) {
	testAccountKeyRolloverMidwayFailure(t, "badgerv2")
}

func TestAccountKeyRolloverEmptyNewIndexBadgerV2(t *testing.T) {
	testAccountKeyRolloverEmptyNewIndex(t, "badgerv2")
}

func TestCreateAccountOccupiedEmptyIndexBadgerV2(t *testing.T) {
	testCreateAccountOccupiedEmptyIndex(t, "badgerv2")
}

func TestAccountKeyRolloverInconsistentIndexesBadgerV2(t *testing.T) {
	testAccountKeyRolloverInconsistentIndexes(t, "badgerv2")
}

func TestAccountCreateAndRolloverConcurrentBadgerV2(t *testing.T) {
	testAccountCreateAndRolloverConcurrent(t, "badgerv2")
}

func TestAccountUpdateAndRolloverConcurrentBadgerV2(t *testing.T) {
	testAccountUpdateAndRolloverConcurrent(t, "badgerv2")
}

func TestAccountKeyRolloverUnsupportedBadgerV1(t *testing.T) {
	store, err := storage.New("badgerv1", filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close Badger V1: %v", err)
		}
	})
	db, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAccountKey(context.Background(), "account", nil, nil); !errors.Is(err, acme.ErrAccountKeyRolloverUnsupported) {
		t.Fatalf("unqualified backend was not refused: %v", err)
	}
}

func TestAccountKeyRolloverEmptyBadgerIndex(t *testing.T) {
	store, err := storage.New("badgerv2", filepath.Join(t.TempDir(), "acme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close Badger V2: %v", err)
		}
	})
	db, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(accountByKeyIDTable, []byte("empty-index"), []byte{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAccountByKeyID(context.Background(), "empty-index"); !acme.IsErrNotFound(err) {
		t.Fatalf("empty index must not authenticate: %v", err)
	}
}

func TestAccountKeyRolloverConcurrentBadgerV2(t *testing.T) {
	algorithms := []string{jose.ES256}
	if mldsa.Supported {
		algorithms = append(algorithms, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87)
	}
	for _, algorithm := range algorithms {
		t.Run(algorithm, func(t *testing.T) {
			store, err := storage.New("badgerv2", filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Errorf("close Badger V2: %v", err)
				}
			})
			db, err := New(store)
			if err != nil {
				t.Fatal(err)
			}
			makeKey := func() *jose.JSONWebKey {
				var private *jose.JSONWebKey
				var err error
				if algorithm == jose.ES256 {
					private, err = jose.GenerateJWK("EC", "P-256", algorithm, "sig", "", 0)
				} else {
					private, err = jose.GenerateJWK(jose.AKP, algorithm, algorithm, "sig", "", 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				public := private.Public()
				return &public
			}
			oldKey, firstKey, secondKey := makeKey(), makeKey(), makeKey()
			account := &acme.Account{Status: acme.StatusValid, Key: oldKey, ProvisionerName: "acme"}
			ctx := context.Background()
			if err := db.CreateAccount(ctx, account); err != nil {
				t.Fatal(err)
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			var group sync.WaitGroup
			for _, candidate := range []*jose.JSONWebKey{firstKey, secondKey} {
				group.Add(1)
				go func(newKey *jose.JSONWebKey) {
					defer group.Done()
					<-start
					results <- db.UpdateAccountKey(ctx, account.ID, oldKey, newKey)
				}(candidate)
			}
			close(start)
			group.Wait()
			close(results)
			successes := 0
			for result := range results {
				if result == nil {
					successes++
				}
			}
			if successes != 1 {
				t.Fatalf("successful concurrent rotations = %d, want 1", successes)
			}
			oldID, _ := acme.KeyToID(oldKey)
			if _, err := db.GetAccountByKeyID(ctx, oldID); !acme.IsErrNotFound(err) {
				t.Fatalf("old key remained active: %v", err)
			}
			active := 0
			for _, key := range []*jose.JSONWebKey{firstKey, secondKey} {
				id, _ := acme.KeyToID(key)
				_, err := db.GetAccountByKeyID(ctx, id)
				if err == nil {
					active++
				} else if !acme.IsErrNotFound(err) {
					t.Fatalf("unexpected key lookup error: %v", err)
				}
			}
			if active != 1 {
				t.Fatalf("active new keys = %d, want 1", active)
			}
		})
	}
}
