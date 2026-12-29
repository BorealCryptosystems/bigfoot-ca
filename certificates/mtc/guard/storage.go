// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func openStore(path string) (database.AtomicStore, error) {
	opened, err := nosql.New(nosql.BBoltDriver, path, nosql.WithFileOptions(database.FileOptions{
		LockTimeout: time.Second,
	}))
	if err != nil {
		return nil, err
	}
	store, ok := opened.(database.AtomicStore)
	if !ok {
		return nil, errors.Join(database.ErrOpNotSupported, opened.Close())
	}
	return store, nil
}
func (s *Store) read(action func(database.ReadTransaction) error) error {
	if s == nil || s.db == nil {
		return ErrCorrupt
	}
	if s.family != nil {
		return s.family.view(s.number, action)
	}
	return s.db.View(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: effect.MaxPublicSnapshotBytes,
	}, action)
}
func (s *Store) write(action func(database.WriteTransaction) error) error {
	if s == nil || s.db == nil {
		return ErrCorrupt
	}
	if s.family != nil {
		return s.family.modify(s.number, false, action)
	}
	return s.db.Modify(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: effect.MaxPublicSnapshotBytes,
	}, action)
}
func createGuardTable(tx database.WriteTransaction, name []byte) ([]byte, error) {
	if err := tx.CreateTable(name); err != nil {
		return nil, err
	}
	return name, nil
}
func guardRecord(tx database.ReadTransaction, table, key []byte) ([]byte, error) {
	value, err := tx.Get(table, key)
	if database.IsErrNotFound(err) && !errors.Is(err, database.ErrTableNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(ErrCorrupt, err)
	}
	return value, nil
}

func (s *Store) writeReservation(action func(database.WriteTransaction) error) error {
	if s != nil && s.family != nil {
		return s.family.modify(s.number, true, action)
	}
	return s.write(action)
}
