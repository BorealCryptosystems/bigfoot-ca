// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"bytes"
	"errors"
)

// SQLAdminTransition is the only store transition exposed by the offline
// standalone administration upgrade. All three preimages are compared in the
// transaction. The caller validates the canonical role and idle barrier.
type SQLAdminTransition struct {
	CurrentRole []byte
	NextRole    []byte
	Barrier     []byte
}

// Transaction never accepts arbitrary SQL, caller-selected table names, DDL
// or additional writes. The initializer remains separate from service pools.
func (c SQLAdminTransition) Transaction() (*Tx, error) {
	if len(c.CurrentRole) == 0 || len(c.CurrentRole) > 4096 ||
		len(c.NextRole) == 0 || len(c.NextRole) > 4096 ||
		bytes.Equal(c.CurrentRole, c.NextRole) || len(c.Barrier) == 0 || len(c.Barrier) > 512 {
		return nil, errors.New("invalid SQL administration role transition")
	}
	role := []byte("bigfoot_authority_role_v1")
	key := []byte("authority")
	tx := new(Tx)
	tx.Cmp(role, key, bytes.Clone(c.CurrentRole))
	tx.Cmp(role, []byte("eab-account-index-v1"), []byte("complete"))
	tx.Cmp([]byte("bigfoot_authority_init_v1"), []byte("pending"), nil)
	tx.Cmp([]byte("acme_classic_finalization_barrier"), []byte("state"), bytes.Clone(c.Barrier))
	tx.Set(role, key, bytes.Clone(c.NextRole))
	return tx, nil
}
