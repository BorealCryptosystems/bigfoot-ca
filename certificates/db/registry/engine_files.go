//go:build windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"time"

	"github.com/smallstep/nosql"
)

func openDB(dir string, engine Engine, create, readonly bool) (backend, error) {
	table := []byte("bigfoot-registry-v1")
	db, err := nosql.OpenLocalKeyspace(string(engine), dir, nosql.LocalKeyspaceOptions{
		FileName:     "ledger.db",
		Table:        table,
		ReadOnly:     readonly,
		ExistingOnly: !create,
		// The outer owner lock already excludes other users. Do not wait for
		// a competing maintenance handle beyond one lock polling interval.
		LockTimeout: 50 * time.Millisecond,
		// The registry already holds the site's exclusive OS ownership lock.
		BorrowedReadLock: readonly,
	})
	if err != nil {
		return backend{}, errors.Join(ErrStore, err)
	}
	return transactionalBackend(db, table, create)
}
