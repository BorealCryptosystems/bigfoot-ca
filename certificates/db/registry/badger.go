// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func openBadger(dir string, engine Engine, create, readonly bool) (backend, error) {
	if engine != BadgerV1 && engine != BadgerV2 {
		return backend{}, ErrInvalid
	}
	store, err := nosql.OpenFlatKeyspace(string(engine), dir, database.FlatKeyspaceOptions{
		Table:        []byte("bigfoot-registry-v1"),
		ReadOnly:     readonly,
		ExistingOnly: !create,
		// The registry already holds the site's exclusive OS ownership lock.
		BorrowedReadLock: readonly,
	})
	if err != nil {
		return backend{}, ErrStore
	}
	return transactionalBackend(store, []byte("bigfoot-registry-v1"), false)
}
