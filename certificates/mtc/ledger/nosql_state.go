// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var noSQLJournalTable = []byte("bigfoot_mtc_journal_v1")
var noSQLACMEOrderTable = []byte("bigfoot_mtc_acme_order_v1")
var noSQLStateKey = []byte("state")
var noSQLPublishedKey = []byte("published")
var noSQLPendingKey = []byte("pending")
var noSQLACMECountKey = []byte("count-acme")
var noSQLLandmarkLatestKey = []byte("landmark-latest")

const noSQLStateVersion = byte(1)
const maxNoSQLStateBytes = 2 + 255 + 8 + 32 + frontierBytes

// MaxNoSQLACMEOrderBytes is the required value capacity for the locator table.
const MaxNoSQLACMEOrderBytes = maxACMEOrderRefBytes

// NoSQLJournalTable returns the authority database table that holds the MTC
// log. Journal transitions are conditional updates on the authority store.
func NoSQLJournalTable() []byte {
	return bytes.Clone(noSQLJournalTable)
}

// NoSQLACMEOrderTable keeps bounded order locators separate from large
// journal values, so a page cannot encounter an unrelated oversized row.
func NoSQLACMEOrderTable() []byte {
	return bytes.Clone(noSQLACMEOrderTable)
}

// NoSQLJournalStateKey identifies the single CAS-protected tree head.
func NoSQLJournalStateKey() []byte {
	return bytes.Clone(noSQLStateKey)
}

// InitialNoSQLJournalState is written by the offline empty-authority
// initializer. Runtime opening never creates a missing table or state row.
func InitialNoSQLJournalState(origin string) ([]byte, error) {
	state := checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}
	if state.Validate() != nil {
		return nil, checkpoint.ErrInvalid
	}
	return encodeNoSQLState(state, make([]byte, frontierBytes)), nil
}

// AddInitialNoSQLJournalState adds the genesis row to the authority's
// conditional publication transaction. The caller must create the table first.
func AddInitialNoSQLJournalState(tx *database.Tx, origin string) ([]byte, error) {
	if tx == nil {
		return nil, checkpoint.ErrInvalid
	}
	initial, err := InitialNoSQLJournalState(origin)
	if err != nil {
		return nil, err
	}
	domain, err := newJournalDomain(origin)
	if err != nil {
		return nil, err
	}
	return addInitialNoSQLJournalState(tx, initial, domain), nil
}

// AddInitialNoSQLFamilyJournalState prepares a new journal with its family's
// existing domain UUID. The origin remains separately bound in each record.
// It performs no writes and does not establish family membership: the owner
// must publish the family catalog and this genesis in the same transaction.
// Invalid input leaves the supplied transaction unchanged.
func AddInitialNoSQLFamilyJournalState(tx *database.Tx, origin string, family uuid.UUID) ([]byte, error) {
	if tx == nil {
		return nil, checkpoint.ErrInvalid
	}
	initial, err := InitialNoSQLJournalState(origin)
	if err != nil {
		return nil, err
	}
	domain, err := journalDomainRecord(origin, family)
	if err != nil {
		return nil, err
	}
	return addInitialNoSQLJournalState(tx, initial, domain), nil
}

func addInitialNoSQLJournalState(tx *database.Tx, initial, domain []byte) []byte {
	tx.Cmp(noSQLJournalTable, domainKey, nil)
	tx.Set(noSQLJournalTable, domainKey, domain)
	tx.Cmp(noSQLJournalTable, noSQLStateKey, nil)
	tx.Set(noSQLJournalTable, noSQLStateKey, initial)
	published := make([]byte, stateBytes)
	root := merkle.EmptyHash()
	copy(published[8:], root[:])
	tx.Cmp(noSQLJournalTable, noSQLPublishedKey, nil)
	tx.Set(noSQLJournalTable, noSQLPublishedKey, published)
	tx.Cmp(noSQLACMEOrderTable, noSQLACMECountKey, nil)
	tx.Set(noSQLACMEOrderTable, noSQLACMECountKey, make([]byte, 8))
	zero := encodeLandmark(Landmark{})
	tx.Cmp(noSQLJournalTable, noSQLLandmarkLatestKey, nil)
	tx.Cmp(noSQLJournalTable, noSQLIndexKey('l', 0), nil)
	tx.Set(noSQLJournalTable, noSQLLandmarkLatestKey, make([]byte, 8))
	tx.Set(noSQLJournalTable, noSQLIndexKey('l', 0), zero[:])
	return initial
}

type boundedJournalDB interface {
	database.DB
	GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
	ListPage(bucket, after []byte, limit, maxValueBytes int) (
		[]*database.Entry, error)
	AuthorityFenceHealth() error
}

// NoSQLJournal borrows one configured authority database. Its entry and
// frontier rows are in that same database; the caller owns its lifetime.
type NoSQLJournal struct {
	// Serializes only the final snapshot swap with advances of the local tree.
	publicationMu   sync.RWMutex
	db              boundedJournalDB
	origin          string
	domain          uuid.UUID
	maxEntries      uint64
	maxEntryBytes   int
	maxPayloadBytes int
	fenced          bool
	workerBound     atomic.Bool
	landmarkBound   atomic.Bool
	family          *NoSQLFamily
	familyNumber    uint16
}

// OpenNoSQLJournal requires a previously initialized log bound to origin.
// It accepts the selected nosql driver and performs no schema mutation.
func OpenNoSQLJournal(store database.DB, origin string,
	maxEntries uint64, maxEntryBytes, maxPayloadBytes int,
) (*NoSQLJournal, error) {
	return openNoSQLJournal(store, origin, maxEntries,
		maxEntryBytes, maxPayloadBytes, true)
}

// OpenLocalNoSQLJournal reads a preinitialized journal in the authority's
// selected embedded driver. The caller owns that store and its lifetime.
func OpenLocalNoSQLJournal(store database.DB, origin string,
	maxEntries uint64, maxEntryBytes, maxPayloadBytes int,
) (*NoSQLJournal, error) {
	return openNoSQLJournal(store, origin, maxEntries,
		maxEntryBytes, maxPayloadBytes, false)
}

func openNoSQLJournal(store database.DB, origin string,
	maxEntries uint64, maxEntryBytes, maxPayloadBytes int, fenced bool,
) (*NoSQLJournal, error) {
	journal, err := inspectNoSQLJournal(store, origin, maxEntries, maxEntryBytes, maxPayloadBytes, fenced)
	if err != nil {
		return nil, err
	}
	domain, err := journal.db.GetBounded(noSQLJournalTable, domainKey, domainRecordBytes)
	if err != nil {
		return nil, err
	}
	journal.domain, err = parseJournalDomain(domain, origin)
	if err != nil {
		return nil, err
	}
	return journal, nil
}

// Inspect the existing state without admitting a runtime journal. The offline
// identity binding also uses this validation before installing its first UUID.
func inspectNoSQLJournal(store database.DB, origin string,
	maxEntries uint64, maxEntryBytes, maxPayloadBytes int, fenced bool,
) (*NoSQLJournal, error) {
	if nilNoSQLDependency(store) || (checkpoint.State{
		Origin: origin, Root: merkle.EmptyHash(),
	}).Validate() != nil || maxEntries == 0 ||
		maxEntries > merkle.MaxTreeSize || maxEntryBytes <= 0 ||
		maxPayloadBytes <= 0 ||
		maxEntryBytes > database.MaxBoundedGetValueBytes ||
		maxPayloadBytes > database.MaxBoundedGetValueBytes {
		return nil, checkpoint.ErrInvalid
	}
	bounded, ok := store.(boundedJournalDB)
	if !ok {
		return nil, ErrCorrupt
	}
	if fenced {
		if err := bounded.AuthorityFenceHealth(); err != nil {
			return nil, err
		}
	}
	journal := &NoSQLJournal{
		db: bounded, origin: origin, maxEntries: maxEntries,
		maxEntryBytes: maxEntryBytes, maxPayloadBytes: maxPayloadBytes,
		fenced: fenced,
	}
	state, _, err := journal.readState()
	if err != nil {
		return nil, err
	}
	root, err := journal.RootAt(state.Size)
	if err != nil || root != state.Root {
		return nil, ErrCorrupt
	}
	if _, err := journal.Published(); err != nil {
		return nil, err
	}
	if _, _, err := journal.acmeCount(); err != nil {
		return nil, err
	}
	if _, err := journal.latestLandmark(); err != nil {
		return nil, err
	}
	return journal, nil
}

func nilNoSQLDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

// Close releases no handle because the authority owns the selected nosql DB.
func (j *NoSQLJournal) Close() error {
	return nil
}

func (j *NoSQLJournal) FencedCheckpointsReady() bool {
	return j != nil && j.db != nil && j.fenced
}

func (j *NoSQLJournal) LocalModeReady() bool {
	return j != nil && j.db != nil && !j.fenced
}

func (j *NoSQLJournal) BindWorker() bool {
	return j != nil && j.db != nil &&
		j.workerBound.CompareAndSwap(false, true)
}

func (j *NoSQLJournal) BindLandmarkManager() bool {
	return j != nil && j.db != nil && j.family == nil &&
		j.landmarkBound.CompareAndSwap(false, true)
}

func encodeNoSQLState(state checkpoint.State, frontier []byte) []byte {
	wire := make([]byte, 2+len(state.Origin)+8+32+frontierBytes)
	wire[0] = noSQLStateVersion
	wire[1] = byte(len(state.Origin))
	offset := 2 + copy(wire[2:], state.Origin)
	binary.BigEndian.PutUint64(wire[offset:offset+8], state.Size)
	offset += 8
	copy(wire[offset:offset+32], state.Root[:])
	offset += 32
	copy(wire[offset:], frontier)
	return wire
}

func decodeNoSQLState(wire []byte) (checkpoint.State, []byte, error) {
	if len(wire) < 2+1+8+32+frontierBytes ||
		len(wire) > maxNoSQLStateBytes || wire[0] != noSQLStateVersion ||
		wire[1] == 0 || len(wire) != 2+int(wire[1])+8+32+frontierBytes {
		return checkpoint.State{}, nil, ErrCorrupt
	}
	offset := 2 + int(wire[1])
	state, err := decodeState(string(wire[2:offset]),
		wire[offset:offset+8], wire[offset+8:offset+40],
		wire[offset+40:])
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	return state, bytes.Clone(wire[offset+40:]), nil
}

func (j *NoSQLJournal) readState() (checkpoint.State, []byte, error) {
	if j == nil || j.db == nil {
		return checkpoint.State{}, nil, ErrCorrupt
	}
	wire, err := j.db.GetBounded(noSQLJournalTable,
		noSQLStateKey, maxNoSQLStateBytes)
	if err != nil {
		return checkpoint.State{}, nil, err
	}
	state, frontier, err := decodeNoSQLState(wire)
	if err != nil || state.Origin != j.origin {
		return checkpoint.State{}, nil, ErrCorrupt
	}
	return state, frontier, nil
}

func (j *NoSQLJournal) State() (checkpoint.State, error) {
	state, _, err := j.readState()
	return state, err
}
