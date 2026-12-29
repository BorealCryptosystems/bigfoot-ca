// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"sync/atomic"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

var noSQLFamilyTable = []byte("mtc_family_catalog")
var noSQLFamilyKey = []byte("catalog")

const familyCatalogBytes = 71
const familyCatalogVersion = 4 // Includes immutable request-to-journal bindings.

// ErrClosedJournal requires a new operation bound to the current journal.
// It never authorizes moving an existing request to another origin.
var ErrClosedJournal = errors.New("mtc ledger: journal is closed; new operation required")

// NoSQLFamilyConfig binds a new family to its CA, key and logical capacity.
// The caller validates the CA certificate, key and owning authority role before
// opening. CAPublicHash is SHA-256 of the configured CA public key. A mirror
// identity is deliberately absent: changing a mirror does not rename a family.
// First is always one. Last is inclusive. No existing store is migrated.
type NoSQLFamilyConfig struct {
	CAID         []byte
	CAPublicHash [32]byte
	Last         uint16
	Capacity     uint64
}

// NoSQLFamilyIdentity is an immutable binding, not an ownership credential or
// an anti-rollback witness. Restoring a copy preserves this identity.
type NoSQLFamilyIdentity struct {
	Domain uuid.UUID
	Hash   [32]byte
}

// NoSQLFamily borrows the authority's existing nosql owner. It has no file,
// connection, background worker, per-log cache or process coordination.
type NoSQLFamily struct {
	fenced        bool
	landmarkBound atomic.Bool
	rotation      sync.Mutex
	store         database.DB
	reader        database.ContextBoundedReader
	config        NoSQLFamilyConfig
	identity      NoSQLFamilyIdentity
}

type familyCatalog struct {
	identity     NoSQLFamilyIdentity
	current      uint16
	lastLandmark uint64
}

func (c NoSQLFamilyConfig) layout() logstore.Layout {
	return logstore.Layout{First: 1, Last: c.Last, Capacity: c.Capacity}
}

func (c NoSQLFamilyConfig) validate() error {
	if c.Last <= 1 || c.Capacity == 0 || c.Capacity > merkle.MaxTreeSize ||
		c.CAPublicHash == [32]byte{} {
		return ErrCorrupt
	}
	_, err := certificate.LogOrigin(c.CAID, c.Last)
	return err
}

// Identity binds a freshly generated domain to this configuration before
// either store is initialized. This permits preparing the independent view
// before publishing the authority catalog. It performs no persistent write.
func (c NoSQLFamilyConfig) Identity(domain uuid.UUID) (NoSQLFamilyIdentity, error) {
	if err := c.validate(); err != nil {
		return NoSQLFamilyIdentity{}, err
	}
	if domain.Version() != 4 || domain.Variant() != uuid.RFC4122 {
		return NoSQLFamilyIdentity{}, ErrCorrupt
	}
	h := sha256.New()
	h.Write([]byte("bigfoot-mtc-family-v2\x00"))
	var fields [12]byte
	binary.BigEndian.PutUint16(fields[:2], 1)
	binary.BigEndian.PutUint16(fields[2:4], c.Last)
	binary.BigEndian.PutUint64(fields[4:], c.Capacity)
	h.Write(fields[:])
	h.Write(domain[:])
	h.Write(c.CAPublicHash[:])
	// The CA ID is the final field; its canonical encoding is validated above.
	h.Write(c.CAID)
	identity := NoSQLFamilyIdentity{Domain: domain}
	copy(identity.Hash[:], h.Sum(nil))
	return identity, nil
}

func (c NoSQLFamilyConfig) encode(state familyCatalog) []byte {
	raw := make([]byte, familyCatalogBytes)
	raw[0] = familyCatalogVersion
	copy(raw[1:17], state.identity.Domain[:])
	copy(raw[17:49], state.identity.Hash[:])
	binary.BigEndian.PutUint16(raw[49:51], 1)
	binary.BigEndian.PutUint16(raw[51:53], c.Last)
	binary.BigEndian.PutUint64(raw[53:61], c.Capacity)
	binary.BigEndian.PutUint16(raw[61:63], state.current)
	binary.BigEndian.PutUint64(raw[63:71], state.lastLandmark)
	return raw
}

func (c NoSQLFamilyConfig) decode(raw []byte) (familyCatalog, error) {
	if len(raw) != familyCatalogBytes || raw[0] != familyCatalogVersion ||
		binary.BigEndian.Uint16(raw[49:51]) != 1 ||
		binary.BigEndian.Uint16(raw[51:53]) != c.Last ||
		binary.BigEndian.Uint64(raw[53:61]) != c.Capacity {
		return familyCatalog{}, ErrCorrupt
	}
	var domain uuid.UUID
	copy(domain[:], raw[1:17])
	identity, err := c.Identity(domain)
	if err != nil || !bytes.Equal(raw[17:49], identity.Hash[:]) {
		return familyCatalog{}, errors.Join(ErrCorrupt, err)
	}
	current := binary.BigEndian.Uint16(raw[61:63])
	if current == 0 || current > c.Last || binary.BigEndian.Uint64(raw[63:71]) > math.MaxInt64 {
		return familyCatalog{}, ErrCorrupt
	}
	return familyCatalog{
		identity: identity, current: current,
		lastLandmark: binary.BigEndian.Uint64(raw[63:71]),
	}, nil
}

// NoSQLFamilyTables lists tables required by the offline initializer. Table
// creation is separate from publication and does not initialize a family.
func NoSQLFamilyTables() [][]byte {
	return [][]byte{NoSQLJournalTable(), NoSQLACMEOrderTable(),
		logstore.LayoutTable(), bytes.Clone(noSQLFamilyTable), bytes.Clone(noSQLFamilyLogs), bytes.Clone(noSQLFamilyLandmarks), bytes.Clone(noSQLFamilyRequests)}
}

// OpenLocalNoSQLFamily reads an existing catalog and its exact key layout.
// It never writes, repairs or initializes missing records. A substituted domain
// after opening is refused on subsequent selections. Caller-owned role checks
// and independent-domain checks are still required before admitting a runtime.
func OpenLocalNoSQLFamily(ctx context.Context, store database.DB, config NoSQLFamilyConfig) (*NoSQLFamily, error) {
	return openNoSQLFamily(ctx, store, config, false)
}

// OpenFencedNoSQLFamily selects the existing owner-checked checkpoint protocol.
// It reads the same family catalog without migration or fallback. All selected
// journals require the caller's existing nosql owner fence for mutations.
func OpenFencedNoSQLFamily(ctx context.Context, store database.DB, config NoSQLFamilyConfig) (*NoSQLFamily, error) {
	return openNoSQLFamily(ctx, store, config, true)
}

func openNoSQLFamily(ctx context.Context, store database.DB, config NoSQLFamilyConfig, fenced bool) (*NoSQLFamily, error) {
	if ctx == nil || nilNoSQLDependency(store) {
		return nil, ErrCorrupt
	}
	if err := config.validate(); err != nil {
		return nil, err
	}
	reader, ok := store.(database.ContextBoundedReader)
	if !ok {
		return nil, database.ErrOpNotSupported
	}
	f := &NoSQLFamily{store: store, reader: reader, config: config, fenced: fenced}
	f.config.CAID = bytes.Clone(config.CAID)
	state, _, err := f.read(ctx)
	if err != nil {
		return nil, err
	}
	f.identity = state.identity
	if _, err := f.scope(ctx, state.current); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *NoSQLFamily) read(ctx context.Context) (familyCatalog, []byte, error) {
	if ctx == nil || f == nil || f.reader == nil {
		return familyCatalog{}, nil, ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return familyCatalog{}, nil, err
	}
	raw, err := f.reader.GetBoundedContext(ctx, noSQLFamilyTable, noSQLFamilyKey, familyCatalogBytes)
	if err != nil {
		return familyCatalog{}, nil, err
	}
	state, err := f.config.decode(raw)
	if err != nil || f.identity.Domain != uuid.Nil && state.identity != f.identity {
		return familyCatalog{}, nil, errors.Join(ErrCorrupt, err)
	}
	return state, raw, nil
}

func (f *NoSQLFamily) scope(ctx context.Context, number uint16) (*logstore.DB, error) {
	return logstore.Open(ctx, f.store, f.config.layout(), number,
		[][]byte{noSQLJournalTable, noSQLACMEOrderTable}, [][]byte{noSQLFamilyTable, noSQLFamilyLogs, noSQLFamilyLandmarks, noSQLFamilyRequests})
}

// Current returns one bounded snapshot. It does not bind a request, select a
// replacement for an existing request or promise that a later append succeeds.
func (f *NoSQLFamily) Current(ctx context.Context) (NoSQLFamilyIdentity, uint16, error) {
	state, _, err := f.read(ctx)
	return state.identity, state.current, err
}

// Journal selects an already-created journal and validates its domain and
// origin. Selection never creates future journals. Append additionally checks
// the current catalog in the same transaction as the journal mutation; older
// journals retain their read and checkpoint-completion operations.
func (f *NoSQLFamily) Journal(ctx context.Context, number uint16, maxEntryBytes, maxPayloadBytes int) (*NoSQLJournal, error) {
	state, _, err := f.read(ctx)
	if err != nil {
		return nil, err
	}
	if number == 0 || number > state.current {
		return nil, ErrCorrupt
	}
	scope, err := f.scope(ctx, number)
	if err != nil {
		return nil, err
	}
	origin, err := certificate.LogOrigin(f.config.CAID, number)
	if err != nil {
		return nil, err
	}
	// Selection only reads immutable state. A lost writer session must not
	// hide previously issued certificates. Every mutation still uses the
	// owner's nosql fence and the receipt-bound protocol selected below.
	journal, err := openNoSQLJournal(scope, origin, f.config.Capacity, maxEntryBytes, maxPayloadBytes, false)
	if err != nil {
		return nil, err
	}
	if journal.domain != state.identity.Domain {
		return nil, ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	journal.fenced = f.fenced
	journal.family, journal.familyNumber = f, number
	return journal, nil
}

func (j *NoSQLJournal) compareFamilyCurrent(tx *database.Tx) error {
	if j.family == nil {
		return nil
	}
	state, raw, err := j.family.read(context.Background())
	if err != nil {
		return err
	}
	if state.current != j.familyNumber {
		return ErrClosedJournal
	}
	if j.domain != state.identity.Domain {
		return ErrCorrupt
	}
	if tx != nil {
		tx.Cmp(noSQLFamilyTable, noSQLFamilyKey, raw)
		domain, err := journalDomainRecord(j.origin, state.identity.Domain)
		if err != nil {
			return err
		}
		tx.Cmp(noSQLJournalTable, domainKey, domain)
	}
	return nil
}

// FencedCheckpointsReady identifies the explicitly selected effect protocol.
// It does not assert ownership health or authorize a mutation.
func (f *NoSQLFamily) FencedCheckpointsReady() bool { return f != nil && f.fenced }
