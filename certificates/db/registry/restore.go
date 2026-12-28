// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"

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

const (
	frozenFile   = "frozen.json"
	backupLedger = "ledger.bin"
	backupAux    = "acme-v4"
)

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
