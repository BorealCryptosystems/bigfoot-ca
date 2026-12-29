// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// DistributionLog supplies a published, immutable journal prefix. A prepared
// checkpoint must remain invisible until its exact SQL confirmation is known.
type DistributionLog interface {
	FencedCheckpointsReady() bool
	AuthorizePublicCheckpoint(effect.Claimer, checkpoint.State) error
	State() (checkpoint.State, error)
	Published() (checkpoint.State, error)
	PublishedCheckpoint() (checkpoint.State, []byte, bool, error)
	RootAt(uint64) (merkle.Hash, error)
	RangeHash(uint64, uint64) (merkle.Hash, error)
	SubtreeConsistencyProof(uint64, uint64, uint64) ([]merkle.Hash, error)
	Entry(uint64) ([]byte, error)
	PublicationInterval(uint64) (uint64, uint64, error)
	ActiveLandmarks(time.Time, int) (uint64, []ledger.Landmark, error)
	PublicSnapshot() (effect.PublicSnapshot, bool, error)
	StorePublicSnapshotFenced(effect.Claimer, effect.PublicSnapshot) (
		effect.PublicSnapshot, []byte, error)
}

// CheckpointView supplies only the most recent signed checkpoint for the
// distribution path. It never exposes the signer to an HTTP request.
type CheckpointView interface {
	LatestSignature() (checkpoint.State, cosign.Signature, bool, error)
}

var _ DistributionLog = (*ledger.Journal)(nil)
var _ DistributionLog = (*ledger.NoSQLJournal)(nil)
var _ CheckpointView = (*cosign.View)(nil)
var _ CheckpointView = (*cosign.NoSQLView)(nil)

func nilDistributionStore(value any) bool {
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
