// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const viewMetadataLimit = effect.MaxPublicSnapshotBytes

func openViewStore(path string) (database.AtomicStore, error) {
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

func (view *View) read(action func(database.ReadTransaction) error) error {
	return view.readLimit(viewMetadataLimit, action)
}
func (view *View) write(action func(database.WriteTransaction) error) error {
	return view.writeLimit(viewMetadataLimit, action)
}
func (view *View) readLimit(maxValue int, action func(database.ReadTransaction) error) error {
	if view == nil || view.db == nil || maxValue <= 0 {
		return ErrView
	}
	return view.db.View(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: max(maxValue, viewMetadataLimit),
	}, action)
}
func (view *View) writeLimit(maxValue int, action func(database.WriteTransaction) error) error {
	if view == nil || view.db == nil || maxValue <= 0 {
		return ErrView
	}
	return view.db.Modify(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: max(maxValue, viewMetadataLimit),
	}, action)
}

func createViewTable(tx database.WriteTransaction, name []byte) ([]byte, error) {
	if err := tx.CreateTable(name); err != nil {
		return nil, err
	}
	return name, nil
}

func viewRecord(tx database.ReadTransaction, table, key []byte) ([]byte, error) {
	data, err := tx.Get(table, key)
	if database.IsErrNotFound(err) && !errors.Is(err, database.ErrTableNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(ErrView, err)
	}
	return data, nil
}
