// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func openGenerationTestDomain(t *testing.T, driver string, role generationDomainRole) generationDomain {
	t.Helper()
	owner, err := authoritydb.OpenForRole(&authoritydb.Config{
		Type:       driver,
		DataSource: filepath.Join(t.TempDir(), "generation.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owner.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	return generationDomain{
		db:        owner,
		identity:  generationRecordFixture().Identity,
		role:      role,
		maxPolicy: 1024,
		limits:    generationRecordLimits{MaxHeads: 2, MaxRanges: 2},
	}
}

func generationTestRaw(t *testing.T, domain generationDomain, version uint64, payload string) generationRaw {
	t.Helper()
	security := generationRecordFixture()
	security.Version = version
	security.Digest = sha256.Sum256([]byte(payload))
	raw, err := domain.encodeComplete(security, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGenerationDomainAtomicPublication(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			domain := openGenerationTestDomain(t, driver, generationConfiguration)
			raw, present, err := domain.capture(t.Context())
			if err != nil || present || !reflect.DeepEqual(raw, generationRaw{}) {
				t.Fatalf("absent schema was not observed without creation: %v", err)
			}
			first := generationTestRaw(t, domain, 1, "public policy one")
			if err := domain.publish(t.Context(), raw, first); !errors.Is(err, ErrState) {
				t.Fatal("publication created schema", err)
			}
			if present, err := nosql.TableExists(domain.db, generationTable); err != nil || present {
				t.Fatal("inspection or refused publication created schema", err)
			}
			if err := domain.db.CreateTable(generationTable); err != nil {
				t.Fatal(err)
			}
			other := openGenerationTestDomain(t, driver, generationAnchor)
			if _, err := OpenWithDatabases(domain.db, other.db, "old-ca/1", 1024); !errors.Is(err, ErrState) {
				t.Fatal("historical opening accepted a generation domain", err)
			}
			if exists, err := nosql.TableExists(other.db, trustTable); err != nil || exists {
				t.Fatal("refused historical opening created state", err)
			}
			if err := domain.publish(t.Context(), raw, first); err != nil {
				t.Fatal(err)
			}
			observed, present, err := domain.capture(t.Context())
			if err != nil || !present || !reflect.DeepEqual(observed, first) {
				t.Fatal("published state not exact", err)
			}
			security, policy, err := domain.decodeComplete(observed)
			if err != nil || security.Version != 1 || string(policy.Payload) != "public policy one" {
				t.Fatal("record bindings lost", err)
			}
			second := generationTestRaw(t, domain, 2, "public policy two")
			third := generationTestRaw(t, domain, 2, "different competing policy")
			start := make(chan struct{})
			results := make(chan error, 2)
			for _, candidate := range []generationRaw{second, third} {
				go func(next generationRaw) {
					<-start
					results <- domain.publish(t.Context(), first, next)
				}(candidate)
			}
			close(start)
			success := 0
			for range 2 {
				err := <-results
				if err == nil {
					success++
				} else if !errors.Is(err, database.ErrCompareFailed) && !errors.Is(err, database.ErrTransactionConflict) {
					t.Fatal("unexpected concurrent write diagnostic", err)
				}
			}
			if success != 1 {
				t.Fatalf("expected one atomic winner, got %d", success)
			}
			winner, _, err := domain.capture(t.Context())
			if err != nil || !reflect.DeepEqual(winner, second) && !reflect.DeepEqual(winner, third) {
				t.Fatal("mixed concurrent result", err)
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			if err := domain.publish(cancelled, winner, generationTestRaw(t, domain, 3, "unused policy")); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation diagnostic lost", err)
			}
			if _, _, err := domain.capture(cancelled); !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled observation treated as absence", err)
			}
			after, _, err := domain.capture(t.Context())
			if err != nil || !reflect.DeepEqual(after, winner) {
				t.Fatal("cancelled operation changed state", err)
			}
		})
	}
}

func TestGenerationDomainLayoutRefusals(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			domain := openGenerationTestDomain(t, driver, generationConfiguration)
			if err := domain.db.CreateTable(generationTable); err != nil {
				t.Fatal(err)
			}
			first := generationTestRaw(t, domain, 1, "public policy")
			if err := domain.publish(t.Context(), generationRaw{}, first); err != nil {
				t.Fatal(err)
			}
			if err := domain.db.Set(generationTable, []byte("foreign"), []byte{1}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := domain.capture(t.Context()); !errors.Is(err, ErrState) {
				t.Fatal("foreign key accepted", err)
			}
			if err := domain.db.Del(generationTable, []byte("foreign")); err != nil {
				t.Fatal(err)
			}
			if err := domain.db.Set(generationTable, generationKeys[generationIdentityField], make([]byte, 33)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := domain.capture(t.Context()); err == nil {
				t.Fatal("oversized identity accepted")
			}
			if err := domain.db.Set(generationTable, generationKeys[generationIdentityField], first[generationIdentityField]); err != nil {
				t.Fatal(err)
			}
			if err := domain.db.CreateTable(trustTable); err != nil {
				t.Fatal(err)
			}
			if _, _, err := domain.capture(t.Context()); !errors.Is(err, ErrState) {
				t.Fatal("historical table accepted alongside generation", err)
			}
			if err := domain.publish(t.Context(), first, generationTestRaw(t, domain, 2, "next policy")); !errors.Is(err, ErrState) {
				t.Fatal("mixed formats allowed a write", err)
			}
			for i, key := range generationKeys {
				value, err := domain.db.GetBounded(generationTable, key, 2048)
				if err != nil || !bytes.Equal(value, first[i]) {
					t.Fatal("refusal modified durable data", err)
				}
			}
		})
	}
}

func TestGenerationDomainRecordBindings(t *testing.T) {
	domain := openGenerationTestDomain(t, "bbolt", generationAnchor)
	first := generationTestRaw(t, domain, 1, "public policy")
	if len(first[generationPolicyField]) != 40 {
		t.Fatal("anchor retained policy payload")
	}
	if err := domain.db.CreateTable(generationTable); err != nil {
		t.Fatal(err)
	}
	for _, field := range []int{generationIdentityField, generationRoleField, generationFormatField, generationPolicyField, generationSecurityField} {
		bad := generationTestRaw(t, domain, 1, "public policy")
		bad[field][0] ^= 1
		if err := domain.publish(t.Context(), generationRaw{}, bad); err == nil {
			t.Fatalf("invalid binding accepted for field %d", field)
		}
	}
	partial := generationRaw{}
	partial[generationIdentityField] = first[generationIdentityField]
	if err := domain.publish(t.Context(), partial, first); !errors.Is(err, ErrState) {
		t.Fatal("partial markers accepted", err)
	}
	if err := domain.publish(t.Context(), generationRaw{}, first); err != nil {
		t.Fatal(err)
	}
	observed, _, err := domain.capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := domain.decodeComplete(observed)
	if err != nil || len(snapshot.Payload) != 0 {
		t.Fatal("anchor exposed payload", err)
	}
	var absent *authoritydb.DB
	if _, err := nosql.TableExists(absent, generationTable); !errors.Is(err, nosql.ErrInvalidHandlePair) {
		t.Fatal("nil owner inspection accepted", err)
	}
	for _, invalidTable := range [][]byte{nil, {}, make([]byte, 256)} {
		if _, err := nosql.TableExists(domain.db, invalidTable); err == nil {
			t.Fatal("unbounded or absent table identifier accepted")
		}
	}
}
