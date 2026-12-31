// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"testing"

	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Interleave an actual committed change after the last point read and
// before the first page of each attempt. The driver serves all reads.
type captureInterleavingDB struct {
	generationDatabase
	beforeFirstPage func()
}

func (db *captureInterleavingDB) NoSQLDB() database.DB { return db.generationDatabase }
func (db *captureInterleavingDB) TransactionScope() database.TransactionScope {
	return database.ScopeOf(db.generationDatabase)
}
func (db *captureInterleavingDB) ListPageContext(ctx context.Context, bucket, after []byte, limit, bound int) ([]*database.Entry, error) {
	if bytes.Equal(bucket, generationTable) && len(after) == 0 {
		db.beforeFirstPage()
	}
	return db.generationDatabase.ListPageContext(ctx, bucket, after, limit, bound)
}

func TestContinuityCaptureInterleaving(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			pair := openGenerationTestPair(t, driver)
			initialGenerationPair(t, pair)
			ctx := t.Context()
			d := pair.configuration
			base, present, err := d.capture(ctx)
			require.NoError(t, err)
			require.True(t, present)
			for _, action := range []string{"changed", "appeared", "disappeared", "exhausted"} {
				t.Run(action, func(t *testing.T) {
					for _, field := range []int{generationPolicyField, generationSecurityField} {
						key := generationKeys[field]
						original := base[field]
						require.NotEmpty(t, original)
						for _, once := range []bool{true, false} {
							// Only raw capture is exercised here. A transient incomplete
							// configuration is never opened as a trust generation.
							if action == "appeared" {
								require.NoError(t, d.db.Del(generationTable, key))
							} else {
								require.NoError(t, d.db.Set(generationTable, key, original))
							}
							attempts := 0
							expected := base
							hooked := d
							hooked.db = &captureInterleavingDB{generationDatabase: d.db, beforeFirstPage: func() {
								attempts++
								require.LessOrEqual(t, attempts, 3)
								if attempts > 1 && action != "exhausted" {
									return
								}
								switch action {
								case "appeared":
									require.NoError(t, d.db.Set(generationTable, key, original))
								case "disappeared":
									require.NoError(t, d.db.Del(generationTable, key))
									expected[field] = nil
								default:
									value := bytes.Clone(original)
									value[len(value)-1] ^= byte(attempts)
									require.NoError(t, d.db.Set(generationTable, key, value))
									expected[field] = value
								}
							}}
							var raw generationRaw
							if once {
								raw, present, err = hooked.captureOnce(ctx)
							} else {
								raw, present, err = hooked.capture(ctx)
							}
							require.True(t, present)
							if once || action == "exhausted" {
								require.ErrorIs(t, err, ErrHeadConflict)
								require.NotErrorIs(t, err, ErrState)
								require.Equal(t, generationRaw{}, raw)
								if once {
									require.Equal(t, 1, attempts)
								} else {
									require.Equal(t, 3, attempts)
								}
							} else {
								require.NoError(t, err)
								require.Equal(t, 2, attempts)
								require.Equal(t, expected, raw)
							}
							observed, ok, readErr := d.capture(ctx)
							require.NoError(t, readErr)
							require.True(t, ok)
							require.Equal(t, expected, observed)
							require.NoError(t, d.db.Set(generationTable, key, original))
						}
					}
				})
			}
		})
	}
}
