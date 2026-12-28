// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type localHead interface {
	Published() (checkpoint.State, error)
	RootAt(uint64) (merkle.Hash, error)
}

// No network or signing under this lock. A later append or publication cannot
// invalidate an already published immutable prefix. Its actual signed times,
// checked by the caller, determine freshness independently of this barrier.
func installLocal(ctx context.Context, mu *sync.RWMutex, j localHead, expected checkpoint.State, swap func()) error {
	if ctx == nil || swap == nil || expected.Size == 0 {
		return ErrConflict
	}
	mu.Lock()
	defer mu.Unlock()
	published, err := j.Published()
	if err != nil {
		return err
	}
	root, err := j.RootAt(expected.Size)
	if err != nil {
		return err
	}
	if expected.Origin != published.Origin || expected.Size > published.Size || root != expected.Root {
		return ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	swap()
	return nil
}

// InstallLocalRefresh calls swap only for a verified, published prefix.
// swap must only store an immutable snapshot and must not call back into j.
func (j *NoSQLJournal) InstallLocalRefresh(ctx context.Context, expected checkpoint.State, swap func()) error {
	if j == nil || j.fenced {
		return ErrConflict
	}
	return installLocal(ctx, &j.publicationMu, j, expected, swap)
}

// InstallLocalRefresh provides the same barrier for the standalone bbolt log.
func (j *Journal) InstallLocalRefresh(ctx context.Context, expected checkpoint.State, swap func()) error {
	if j == nil || j.checkpointFenced.Load() {
		return ErrConflict
	}
	return installLocal(ctx, &j.publicationMu, j, expected, swap)
}
