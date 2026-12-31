// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Expire a real child context exactly at the first page of the second
// anchor observation. The first observation must have seen the mismatch.
// The NoSQL driver supplies both the returned page and the error.
type expireGenerationPage struct {
	*captureInterleavingDB
	observations *int
	driverErr    error
}

func (db *expireGenerationPage) ListPageContext(ctx context.Context, bucket, after []byte, limit, bound int) ([]*database.Entry, error) {
	if len(after) != 0 || *db.observations != 1 {
		return db.captureInterleavingDB.ListPageContext(ctx, bucket, after, limit, bound)
	}
	expired, cancel := context.WithDeadline(ctx, time.Now())
	defer cancel()
	<-expired.Done()
	rows, err := db.captureInterleavingDB.ListPageContext(expired, bucket, after, limit, bound)
	db.driverErr = err
	return rows, err
}

// A local ListPageContext checks its context on entry to the owner, then
// around the non-interruptible page fetch in the NoSQL driver. Synchronize
// the genuine deadline with that last check. Do not override any error.
type pageReturnDeadline struct {
	context.Context
	checks atomic.Int32
}

func (ctx *pageReturnDeadline) Err() error {
	if ctx.checks.Add(1) == 3 {
		<-ctx.Done()
	}
	return ctx.Context.Err()
}

// Expire inside a real local NoSQL snapshot, after fetching the first
// record. Only the driver's deadline check can prevent the second visit.
// The test clock advances when the visitor blocks, independent of I/O speed.
func checkLocalReadExpiry(t *testing.T, db generationDatabase) {
	t.Helper()
	scanner := db.(interface {
		ScanRangeContext(context.Context, []byte, database.RangeOptions, func(*database.Entry) error) error
	})
	options := database.RangeOptions{First: generationKeys[generationFormatField], Limit: 2, MaxValueBytes: 1 << 20}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		visited := 0
		err := scanner.ScanRangeContext(ctx, generationTable, options, func(row *database.Entry) error {
			visited++
			require.NoError(t, ctx.Err())
			require.NotEmpty(t, row.Value)
			<-ctx.Done()
			return nil
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 1, visited)

		// The generation reader uses the paged interface. A normal page
		// exists, but a deadline observed on return must suppress it.
		rows, err := db.ListPageContext(t.Context(), generationTable, nil, 2, options.MaxValueBytes)
		require.NoError(t, err)
		require.Len(t, rows, 2)
		pageCtx, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()
		barrier := &pageReturnDeadline{Context: pageCtx}
		rows, err = db.ListPageContext(barrier, generationTable, nil, 2, options.MaxValueBytes)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, pageCtx.Err(), context.DeadlineExceeded)
		require.EqualValues(t, 3, barrier.checks.Load())
		require.Nil(t, rows)
		t.Log("NoSQL local expiry after one visited record and at page return dropped all remaining rows")
	})
}

func exerciseGenerationReadBoundaries(t *testing.T, pair generationPair) {
	t.Helper()
	f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
	f.document.Revocation = "crl"
	f.document.MaxCRLBytes, f.document.MaxCRLEntries = 1<<20, 10
	writer, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	require.NoError(t, err)
	installUsageGeneration(t, writer, f.document, []GenerationLogEvidence{f.evidence}, f.now)
	store, err := OpenGenerationForInspection(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
	require.NoError(t, err)

	for _, name := range []string{"head", "policy", "crl", "exhausted", "deadline", "canceled"} {
		if !t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			before, err := writer.pair.capture(ctx)
			require.NoError(t, err)
			current, err := before.current()
			require.NoError(t, err)
			next, payload := current.security, current.policy.Payload
			mismatch := ErrGenerationHeadMismatch
			switch name {
			case "policy":
				f.document.PolicyVersion++
				updated, approval, _ := localGenerationInput(t, f.document, nil, f.now)
				payload = updated
				next.Version, next.Digest = approval.PolicyVersion, approval.Digest
				mismatch = ErrGenerationPolicyMismatch
			case "crl":
				policy, err := f.document.policyForLog(f.document.LogRange.First, f.now)
				require.NoError(t, err)
				policy.Certificate.CRLDER = f.crl(t, 7, false)
				status, err := certificate.InspectCurrentCRL(policy.Certificate)
				require.NoError(t, err)
				next.CRL = &generationCRL{Number: status.Number, DERHash: status.DERHash}
				mismatch = ErrGenerationCRLMismatch
			default:
				next.Heads[0].Size++
				next.Heads[0].Root[0]++
			}
			a, err := writer.pair.anchor.encodeComplete(next, payload)
			require.NoError(t, err)
			b, err := writer.pair.configuration.encodeComplete(next, payload)
			require.NoError(t, err)
			require.NoError(t, writer.pair.anchor.publish(ctx, before.anchor, a))
			partial, err := writer.pair.capture(ctx)
			require.NoError(t, err)
			_, err = partial.current()
			require.ErrorIs(t, err, ErrGenerationIncomplete)
			require.ErrorIs(t, err, mismatch)
			for _, cause := range []error{ErrGenerationPolicyMismatch, ErrGenerationHeadMismatch, ErrGenerationCRLMismatch} {
				if cause != mismatch {
					require.NotErrorIs(t, err, cause)
				}
			}

			readCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			var stop error
			switch name {
			case "exhausted":
				stop = ErrGenerationIncomplete
			case "deadline":
				stop = context.DeadlineExceeded
			case "canceled":
				stop = context.Canceled
			}
			// The first configuration read is complete before this hook. The
			// separate writer may now commit, but the first observation must
			// still see the old configuration and the updated anchor.
			attempts := 0
			reader := *store
			observed := &captureInterleavingDB{generationDatabase: store.pair.anchor.db, beforeFirstPage: func() {
				attempts++
				if attempts == 1 {
					switch stop {
					case nil:
						require.NoError(t, writer.pair.configuration.publish(ctx, before.configuration, b))
					case context.Canceled:
						cancel()
					}
				}
			}}
			reader.pair.anchor.db = observed
			if stop == context.DeadlineExceeded {
				reader.pair.anchor.db = &expireGenerationPage{captureInterleavingDB: observed, observations: &attempts}
			}
			result, err := reader.ReadGeneration(readCtx, f.now)
			if stop == nil {
				require.NoError(t, err)
				require.Equal(t, 2, attempts)
				require.Equal(t, next.Version, result.Version)
				require.Equal(t, next.Digest, result.Digest)
				return
			}
			require.ErrorIs(t, err, stop)
			require.Zero(t, result)
			if stop == context.DeadlineExceeded {
				require.Equal(t, 2, attempts)
				require.ErrorIs(t, reader.pair.anchor.db.(*expireGenerationPage).driverErr, context.DeadlineExceeded)
				require.NoError(t, readCtx.Err(), "expiry must originate at the enumeration, not the caller")
				if database.ScopeOf(store.pair.anchor.db) == database.ExclusiveFileTransactions {
					checkLocalReadExpiry(t, store.pair.anchor.db)
				}
			}
			if stop == ErrGenerationIncomplete {
				require.ErrorIs(t, err, mismatch)
				require.Equal(t, 9, attempts)
			}
			// Neither exhaustion nor cancellation may repair, roll back or
			// otherwise alter either domain. Only the writer may finish.
			after, err := writer.pair.capture(ctx)
			require.NoError(t, err)
			require.Equal(t, partial.configuration, after.configuration)
			require.Equal(t, partial.anchor, after.anchor)
			require.NoError(t, writer.pair.configuration.publish(ctx, before.configuration, b))
		}) {
			t.FailNow()
		}
	}
}
