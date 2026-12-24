// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
)

type localHead interface {
	State() (checkpoint.State, error)
	Published() (checkpoint.State, error)
}

// No network or signing under this lock. A published head cannot advance
// beyond State, so excluding appends closes the check-to-swap race.
func installLocal(ctx context.Context, mu *sync.RWMutex, j localHead, expected checkpoint.State, swap func()) error {
	if ctx == nil || swap == nil || expected.Size == 0 {
		return ErrConflict
	}
	mu.Lock()
	defer mu.Unlock()
	current, err := j.State()
	if err != nil {
		return err
	}
	published, err := j.Published()
	if err != nil {
		return err
	}
	if current != expected || published != expected {
		return ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	swap()
	return nil
}

// InstallLocalRefresh calls swap only while the unfenced head is unchanged.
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
