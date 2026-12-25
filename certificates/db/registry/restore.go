// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

// RecoveryLimits bound one frozen image, its fact inventory and every
// observation set. All limits are mandatory. MaxBytes is a byte budget.
// Public inventory metadata must also fit one registry record.
type RecoveryLimits struct {
	MaxRows   int
	MaxFiles  int
	MaxScopes int
	MaxOpen   int
	MaxBytes  int64
}

func (l RecoveryLimits) valid() bool {
	return l.MaxRows > 0 && l.MaxFiles > 0 && l.MaxScopes > 0 && l.MaxOpen > 0 && l.MaxBytes > 0
}

// FrozenScope records the greatest number consumed even if no signature
// or publication was confirmed. Pending and Staged are historical evidence.
type FrozenScope struct {
	CRLCheckpoint
	Owner   Path
	Term    uint64
	Phase   CRLPhase
	Pending Digest
	Staged  Digest
}

// FrozenOperation records uncommitted and uncertain operations separately.
// No private material, authorization token or DER is exposed in the receipt.
type FrozenOperation struct {
	ID         uuid.UUID
	State      EffectState
	Commitment Digest
	Version    uint64
}

// FrozenInventory must be authenticated separately from the copied files.
// Ledger covers every length-framed key and value in canonical key order.
// Ancillary binds the separate converted ACME and replay store, if any.
type FrozenInventory struct {
	Config         Config
	Revision       Revision
	Ledger         Digest
	AuthorityFacts Digest
	Ancillary      Digest
	Rows           int
	Blocks         uint64
	BlockHistory   Digest
	Domains        []uuid.UUID
	Scopes         []FrozenScope
	Open           []FrozenOperation
}

// Digest is the identity to protect with the offline backup. Zero indicates
// that the inventory exceeds the metadata limit.
func (f FrozenInventory) Digest() Digest { return publicHash(f) }

// RestorePhase reports durable progress. Only Restored permits service.
type RestorePhase string

const (
	RestoreSuspended    RestorePhase = "SUSPENDED"
	RestoreRepublishing RestorePhase = "REPUBLISHING"
	Restored            RestorePhase = "OPEN"
)

// Restoration is a non-secret, local status receipt. A missing record is
// never evidence that a new restore attempt should be created.
type Restoration struct {
	Attempt   uuid.UUID
	Phase     RestorePhase
	Inventory Digest
	Config    Config
	Proof     Digest
}

// HistoricalList is an archived or read-back complete list. URL is an
// exact historical distribution URL, or empty for a protected local copy.
type HistoricalList struct {
	Scope Digest
	URL   string
	DER   []byte
}

// RestoreProof is provided by the authenticated offline recovery operator.
// Coverage authenticates a final inventory covering every possible write
// through isolation. A public list alone never establishes this upper bound.
// Confirmation and Exclusion are references to the independent operator
// decision and isolation evidence, not credentials. PeerEvidence covers the
// current block and commitment registers of every other guarded domain.
type RestoreProof struct {
	Attempt   uuid.UUID
	Inventory Digest
	Final     FrozenInventory
	// FinalSeal comes from protected storage independent of the target.
	FinalSeal    Digest
	Coverage     Digest
	Confirmation Digest
	Actor        Digest
	Exclusion    Digest
	PeerEvidence map[uuid.UUID]Digest
	Observations []HistoricalList
	At           time.Time
}

const (
	restoreIntentFile    = "restore.json"
	restoreInstalledFile = "installed.json"
	frozenFile           = "frozen.json"
	backupLedger         = "ledger.bin"
	backupAux            = "acme-v4"
)

type restoreIntent struct {
	Attempt   uuid.UUID
	Inventory Digest
	Limits    RecoveryLimits
	Config    Config
}

func (s *Store) checkRecoveryHandle(tx transaction) error {
	r := s.recovery
	current, err := read[Restoration](tx, s.config.index("restoration", r.Attempt[:]))
	if err != nil || current != *r || current.Phase != RestoreRepublishing || current.Config != s.config || !current.hasApproval(tx) {
		return ErrConflict
	}
	return nil
}

func (r Restoration) hasApproval(tx transaction) bool {
	a, err := read[restoreApproval](tx, r.Config.index("restore-approval", r.Attempt[:]))
	if err != nil || a.Attempt != r.Attempt || a.Inventory != r.Inventory ||
		!present(a.FinalSeal) || !present(a.Actor) || !present(a.Exclusion) ||
		!present(a.Coverage) || !present(a.Confirmation) || !present(r.Proof) || publicHash(a) != r.Proof {
		return false
	}
	id, err := read[uuid.UUID](tx, r.Config.index("restored-epoch", number(r.Config.Epoch)))
	return err == nil && id == r.Attempt
}

func (i restoreIntent) suspended() Restoration {
	return Restoration{Attempt: i.Attempt, Inventory: i.Inventory, Config: i.Config, Phase: RestoreSuspended}
}

func restoreIntentAt(dir string, attempt uuid.UUID) (restoreIntent, error) {
	i, err := metadata[restoreIntent](dir, restoreIntentFile)
	if err != nil || !privateDir(dir) || !validID(attempt) || i.Attempt != attempt || !i.Config.valid() || !present(i.Inventory) || !i.Limits.valid() {
		return restoreIntent{}, ErrInvalid
	}
	return i, nil
}

func sameOrPublish(dir, name string, v any) error {
	err := publish(dir, name, v)
	if err != ErrConflict {
		return err
	}
	expected, err := json.Marshal(v)
	if err != nil {
		return ErrInvalid
	}
	raw, err := metadata[json.RawMessage](dir, name)
	if err != nil || sha256.Sum256(expected) != sha256.Sum256(raw) {
		return ErrConflict
	}
	return nil
}

func restoreStatus(tx transaction, i restoreIntent) (Restoration, error) {
	r, err := read[Restoration](tx, i.Config.index("restoration", i.Attempt[:]))
	if err == ErrMissing && checkLiveMode(tx, i.Config, false) == nil {
		return i.suspended(), nil
	}
	base := r.Config
	base.Epoch = i.Config.Epoch
	if err != nil || r.Attempt != i.Attempt || r.Inventory != i.Inventory || !present(r.Proof) ||
		base != i.Config || r.Config.Epoch != i.Config.Epoch+1 || !r.hasApproval(tx) ||
		r.Phase != RestoreRepublishing && r.Phase != Restored || checkMode(tx, r.Config, false) != nil {
		return Restoration{}, ErrStore
	}
	return r, nil
}

// RestoreState reads the attempt under the same exclusive site ownership
// as Open. It does not advance an epoch or repair unfinished installation.
func RestoreState(dir string, attempt uuid.UUID) (out Restoration, err error) {
	i, err := restoreIntentAt(dir, attempt)
	if err != nil {
		return Restoration{}, err
	}
	owner, err := acquire(dir, i.Config.Site)
	if err != nil {
		return Restoration{}, err
	}
	defer func() {
		if owner.Close() != nil {
			out = Restoration{}
			err = ErrStore
		}
	}()
	if err = matches(dir, restoreInstalledFile, i.Config); err != nil {
		if err == ErrMissing {
			return i.suspended(), nil
		}
		return Restoration{}, err
	}
	return inspectRestoration(dir, i)
}

func inspectRestoration(dir string, i restoreIntent) (Restoration, error) {
	path := filepath.Join(dir, dataDir)
	if !privateDir(path) {
		return Restoration{}, ErrStore
	}
	backend, err := openDB(path, i.Config.Site.Engine, false, true)
	if err != nil {
		return Restoration{}, err
	}
	var state Restoration
	err = backend.view(func(tx transaction) error {
		state, err = restoreStatus(tx, i)
		return err
	})
	if backend.close() != nil || err != nil {
		return Restoration{}, ErrStore
	}
	return state, nil
}

// OpenRecovery admits observations, guarded reconciliation and publication.
// Ordinary reservation, issuance, activation and delivery stay unavailable.
func OpenRecovery(dir string, c Config, attempt uuid.UUID) (*Store, error) {
	i, err := restoreIntentAt(dir, attempt)
	if err != nil || !c.valid() || i.Config.Site != c.Site || matches(dir, restoreInstalledFile, i.Config) != nil {
		return nil, ErrInvalid
	}
	owner, err := acquire(dir, c.Site)
	if err != nil {
		return nil, err
	}
	store, err := openRestoring(dir, i, owner)
	if err != nil {
		owner.Close()
		return nil, err
	}
	if store.config != c || store.recovery.Phase != RestoreRepublishing {
		if store.Close() != nil {
			return nil, ErrStore
		}
		return nil, ErrConflict
	}
	return store, nil
}

func openRestoring(dir string, i restoreIntent, owner *os.File) (*Store, error) {
	path := filepath.Join(dir, dataDir)
	// Probe the stored attempt and epoch before any write handle,
	// then compare again on the same exclusively owned site.
	before, err := inspectRestoration(dir, i)
	if err != nil {
		return nil, err
	}
	b, err := openDB(path, i.Config.Site.Engine, false, false)
	if err != nil {
		return nil, err
	}
	var state Restoration
	err = b.view(func(tx transaction) error {
		state, err = restoreStatus(tx, i)
		return err
	})
	if err != nil || before != state {
		if b.close() != nil {
			return nil, ErrStore
		}
		return nil, ErrConflict
	}
	return &Store{owner: owner, db: b, config: state.Config, now: time.Now, recovery: &state}, nil
}

func recoveryContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}

func (f FrozenInventory) valid(l RecoveryLimits) bool {
	if !l.valid() || !f.Config.valid() || !validCounter(f.Revision.Number) || !present(f.Ledger) || !present(f.AuthorityFacts) ||
		f.Rows <= 0 || f.Rows > l.MaxRows || f.Blocks > uint64(f.Rows) || !present(f.BlockHistory) ||
		len(f.Domains) == 0 || len(f.Domains) > MaxPlanIssuers || len(f.Scopes) > l.MaxScopes ||
		len(f.Open) > l.MaxOpen || present(f.Config.Site.Source) && !present(f.Ancillary) {
		return false
	}
	for _, scope := range f.Scopes {
		if scope.Reserved != "" && !validSerial(scope.Reserved) || scope.Published.Number != "" && !validSerial(scope.Published.Number) || !present(scope.Scope) || !validCounter(scope.Term) || scope.Phase != CRLRepublishing && scope.Phase != CRLOpen && scope.Phase != CRLSuspended || scope.Sequence > uint64(f.Rows) ||
			present(scope.Decisions) != (scope.Sequence > 0) {
			return false
		}
	}
	for _, op := range f.Open {
		if !validID(op.ID) || op.State != EffectReserved && op.State != EffectUncertain && op.State != EffectIsolated {
			return false
		}
	}
	return present(f.Digest())
}
