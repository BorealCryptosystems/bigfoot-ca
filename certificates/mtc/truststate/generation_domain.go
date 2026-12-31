// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"errors"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// GenerationTableName identifies the new-instance trust schema. It is not
// compatible with the historical trust table; no automatic adoption exists.
const GenerationTableName = "bigfoot_mtc_generation_v1"

var generationTable = []byte(GenerationTableName)

const (
	generationIdentityField = iota
	generationRoleField
	generationFormatField
	generationPolicyField
	generationSecurityField
	generationFieldCount
)

var generationKeys = [generationFieldCount][]byte{
	[]byte("identity"), []byte("role"), []byte("format"),
	[]byte("policy"), []byte("security"),
}

type generationDomainRole byte

const (
	generationConfiguration generationDomainRole = 1
	generationAnchor        generationDomainRole = 2
)

type generationDatabase interface {
	boundedDatabase
	database.ContextBoundedReader
	database.ContextPager
	database.ContextUpdater
	ListPage(bucket, after []byte, limit, maxValueBytes int) ([]*database.Entry, error)
}

// A raw capture owns its values. Nil means absent, not an empty stored value.
// It is used for transaction preconditions, never as a validation attestation.
type generationRaw [generationFieldCount][]byte

type generationDomain struct {
	db        generationDatabase
	identity  [32]byte
	role      generationDomainRole
	maxPolicy int
	limits    generationRecordLimits
	// A transition can replace a larger old representation with a smaller
	// coalesced one. Read bounds cover both; write limits remain those above.
	readSecurityBytes int
	// Set only for an explicit administrative application. Shared stores still
	// require their independently prepared schema; ordinary transitions refuse.
	createMissingTable bool
	// Only the local preparation or exact completion of an anchored
	// approval may bind this transition to a recovery reference.
	resolution *CheckpointResolution
}

func (d generationDomain) valueLimits() ([generationFieldCount]int, error) {
	security, err := d.limits.maxBytes()
	if err != nil || d.db == nil || d.maxPolicy <= 0 || d.maxPolicy > database.MaxBoundedGetValueBytes-40 ||
		d.readSecurityBytes < 0 || d.readSecurityBytes > database.MaxBoundedGetValueBytes ||
		d.role != generationConfiguration && d.role != generationAnchor {
		return [generationFieldCount]int{}, errors.Join(ErrState, err)
	}
	security = max(security, d.readSecurityBytes)
	policy := 40
	if d.role == generationConfiguration {
		policy += d.maxPolicy
	}
	return [generationFieldCount]int{32, 1, 1, policy, security}, nil
}

// capture never creates schema or records. Its reads are deliberately not
// claimed to form a transaction: publication compares every captured value.
// The reader also checks semantic record bindings before exposing a snapshot.
func (d generationDomain) capture(ctx context.Context) (generationRaw, bool, error) {
	// A different known row between the point read and enumeration is
	// a changed snapshot. Discard all fields and collect them again.
	for attempt := 0; ; attempt++ {
		raw, present, err := d.captureOnce(ctx)
		if !errors.Is(err, ErrHeadConflict) || attempt == 2 {
			return raw, present, err
		}
	}
}
func (d generationDomain) captureOnce(ctx context.Context) (generationRaw, bool, error) {
	var raw generationRaw
	if err := database.ValidateContextGet(ctx); err != nil {
		return raw, false, err
	}
	limits, err := d.valueLimits()
	if err != nil {
		return raw, false, err
	}
	legacy, err := nosql.TableExists(d.db, trustTable)
	if err != nil || legacy {
		return raw, false, errors.Join(ErrState, err)
	}
	present, err := nosql.TableExists(d.db, generationTable)
	if err != nil || !present {
		return raw, present, err
	}
	for i, key := range generationKeys {
		value, err := d.db.GetBoundedContext(ctx, generationTable, key, limits[i])
		if database.IsErrNotFound(err) {
			continue
		}
		if err != nil || len(value) == 0 {
			return generationRaw{}, true, errors.Join(ErrState, err)
		}
		raw[i] = value
	}
	// Detect foreign keys with one bounded row per read. The table has exactly
	// five permitted keys; a sixth row is always invalid. Page values are
	// globally bounded, while the point reads above enforce each field limit.
	maxValue := max(limits[generationPolicyField], limits[generationSecurityField])
	var after []byte
	var observed [generationFieldCount]bool
	for count := 0; count <= generationFieldCount; count++ {
		rows, err := d.db.ListPageContext(ctx, generationTable, after, 1, maxValue)
		if err != nil {
			return generationRaw{}, true, errors.Join(ErrState, err)
		}
		if len(rows) == 0 {
			for i, value := range raw {
				if value != nil && !observed[i] {
					return generationRaw{}, true, ErrHeadConflict
				}
			}
			return raw, true, nil
		}
		if len(rows) != 1 || rows[0] == nil || count == generationFieldCount {
			return generationRaw{}, true, ErrState
		}
		found := false
		for i, key := range generationKeys {
			if bytes.Equal(key, rows[0].Key) {
				if raw[i] == nil || !bytes.Equal(raw[i], rows[0].Value) {
					return generationRaw{}, true, ErrHeadConflict
				}
				observed[i], found = true, true
				break
			}
		}
		if !found || len(after) != 0 && bytes.Compare(after, rows[0].Key) >= 0 {
			return generationRaw{}, true, ErrState
		}
		after = rows[0].Key
	}
	return generationRaw{}, true, ErrState
}

// publish changes one domain atomically through nosql. Explicit administrative
// application alone can enable creation of a missing local table in the same
// transaction. This helper cannot perform DDL on a shared service handle.
func (d generationDomain) publish(ctx context.Context, previous, next generationRaw) error {
	return d.publishWithWindow(ctx, previous, next, nil)
}

func (d generationDomain) publishWithWindow(ctx context.Context, previous, next generationRaw, window *generationTimeWindow) error {
	tx, update, err := d.preparePublication(ctx, previous, next, window)
	if err != nil {
		return generationBeforeWriteError{err}
	}
	// Cancellation observed here precedes invocation of the native operation.
	// Cancellation returned by the driver may instead have an unknown outcome.
	if err := database.ValidateContextGet(ctx); err != nil {
		return generationBeforeWriteError{err}
	}
	return update(ctx, tx)
}

// generationBeforeWriteError identifies local validation/capability failures,
// rather than guessing whether a driver's commit succeeded from its error.
type generationBeforeWriteError struct{ cause error }

func (e generationBeforeWriteError) Error() string { return e.cause.Error() }
func (e generationBeforeWriteError) Unwrap() error { return e.cause }

func (d generationDomain) preparePublication(ctx context.Context, previous, next generationRaw, window *generationTimeWindow) (*database.Tx, func(context.Context, *database.Tx) error, error) {
	if err := database.ValidateContextGet(ctx); err != nil {
		return nil, nil, err
	}
	limits, err := d.valueLimits()
	if err != nil {
		return nil, nil, err
	}
	for i := range generationKeys {
		if len(next[i]) == 0 || len(next[i]) > limits[i] || len(previous[i]) > limits[i] {
			return nil, nil, ErrState
		}
	}
	security, _, err := d.decodeComplete(next)
	if err != nil {
		return nil, nil, err
	}
	if err := security.validate(d.limits); err != nil {
		return nil, nil, err
	}
	if previous[generationPolicyField] != nil || previous[generationSecurityField] != nil {
		old, _, err := d.decodeComplete(previous)
		if err != nil {
			return nil, nil, err
		}
		if err := approvedGenerationFloor(old, security, d.limits, d.resolution); err != nil {
			return nil, nil, err
		}
	} else if err := d.validateMarkers(previous, true); err != nil {
		return nil, nil, err
	}
	legacy, err := nosql.TableExists(d.db, trustTable)
	if err != nil || legacy {
		return nil, nil, errors.Join(ErrState, err)
	}
	present, err := nosql.TableExists(d.db, generationTable)
	if err != nil {
		return nil, nil, errors.Join(ErrState, err)
	}
	tx := new(database.Tx)
	if !present {
		scope, err := nosql.HandleTransactionScope(d.db)
		if err != nil || !d.createMissingTable || scope != database.ExclusiveFileTransactions {
			return nil, nil, errors.Join(ErrState, err)
		}
		// Creation and all record comparisons/writes belong to one local
		// transaction. A failed comparison cannot leave an initialized table.
		tx.CreateTable(generationTable)
	}
	for i, key := range generationKeys {
		tx.Cmp(generationTable, key, previous[i])
	}
	if window != nil {
		if err := window.appendTo(tx); err != nil {
			return nil, nil, err
		}
	}
	for i, key := range generationKeys {
		tx.Set(generationTable, key, next[i])
	}
	if !present {
		if window != nil {
			init, ok := d.db.(database.ContextClockedInitializer)
			if !ok {
				return nil, nil, database.ErrOpNotSupported
			}
			return tx, init.InitializeWithClockContext, nil
		}
		initializer, ok := d.db.(database.ContextInitializer)
		if !ok {
			return nil, nil, database.ErrOpNotSupported
		}
		return tx, initializer.InitializeContext, nil
	}
	if window != nil {
		updater, ok := d.db.(database.ContextClockedUpdater)
		if !ok {
			return nil, nil, database.ErrOpNotSupported
		}
		return tx, updater.UpdateWithClockContext, nil
	}
	return tx, d.db.UpdateContext, nil
}
