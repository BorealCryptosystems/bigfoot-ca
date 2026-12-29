// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func openMirrorStore(path string) (database.AtomicStore, error) {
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
func (r *Replica) read(action func(database.ReadTransaction) error) error {
	if r == nil || r.state == nil {
		return ErrReplica
	}
	return r.state.View(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: effect.MaxPublicSnapshotBytes,
	}, action)
}
func (r *Replica) write(action func(database.WriteTransaction) error) error {
	if r == nil || r.state == nil || r.readOnly {
		return ErrReplica
	}
	return r.state.Modify(context.Background(), database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: effect.MaxPublicSnapshotBytes,
	}, action)
}
func createMirrorTable(tx database.WriteTransaction, name []byte) ([]byte, error) {
	if err := tx.CreateTable(name); err != nil {
		return nil, err
	}
	return name, nil
}
func mirrorRecord(tx database.ReadTransaction, table, key []byte) ([]byte, error) {
	value, err := tx.Get(table, key)
	if database.IsErrNotFound(err) && !errors.Is(err, database.ErrTableNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(ErrReplica, err)
	}
	return value, nil
}
