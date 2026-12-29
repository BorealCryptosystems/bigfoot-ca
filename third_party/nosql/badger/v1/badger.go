//go:build !nobadger && !nobadgerv1

package badger

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"sync"
	"time"

	"github.com/dgraph-io/badger"
	"github.com/dgraph-io/badger/options"
	"github.com/pkg/errors"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/badgerlayout"
)

// DB is a wrapper over *badger.DB,
type DB struct {
	db        *badger.DB
	lifecycle sync.RWMutex
}

// Open opens or creates a BoltDB database in the given path.
func (db *DB) Open(dir string, opt ...database.Option) (err error) {
	if db == nil {
		return database.ErrTransactionClosed
	}
	db.lifecycle.Lock()
	defer db.lifecycle.Unlock()
	if db.db != nil {
		return errors.New("Badger database is already open")
	}
	opts := &database.Options{}
	for _, o := range opt {
		if err := o(opts); err != nil {
			return err
		}
	}
	if opts.MaxOpenConns != 0 {
		return errors.Wrap(database.ErrOpNotSupported, "connection pool limits require a shared store")
	}
	if opts.File != nil && opts.File.OpenFile != nil {
		return database.ErrOpNotSupported
	}

	bo := badger.DefaultOptions(dir)

	// Set the Table and Value LoadingMode - default is MemoryMap. Low memory/RAM
	// systems may want to use FileIO.
	switch strings.ToLower(opts.BadgerFileLoadingMode) {
	case "", database.BadgerMemoryMap, "memorymap":
		bo.TableLoadingMode = options.MemoryMap
		bo.ValueLogLoadingMode = options.MemoryMap
	case database.BadgerFileIO:
		bo.TableLoadingMode = options.FileIO
		bo.ValueLogLoadingMode = options.FileIO
	default:
		return badger.ErrInvalidLoadingMode
	}

	if opts.ValueDir != "" {
		bo.ValueDir = opts.ValueDir
	} else {
		bo.ValueDir = dir
	}
	if opts.File != nil {
		// Badger's native lock fails immediately rather than waiting; this
		// remains within LockTimeout and requires no retry process.
		bo.ReadOnly = opts.File.ReadOnly
		bo.Truncate = false
		if opts.File.ExistingOnly {
			if err := badgerlayout.CheckExisting(dir, bo.ValueDir); err != nil {
				return err
			}
		}
	}

	db.db, err = badger.Open(bo)
	return errors.Wrap(err, "error opening Badger database")
}

// Close closes the DB database.
func (db *DB) Close() error {
	if db == nil {
		return database.ErrTransactionClosed
	}
	db.lifecycle.Lock()
	defer db.lifecycle.Unlock()
	if db.db == nil {
		return database.ErrTransactionClosed
	}
	native := db.db
	db.db = nil
	return errors.Wrap(native.Close(), "error closing Badger database")
}

// CreateTable creates a token element with the 'bucket' prefix so that such
// that their appears to be a table.
func (db *DB) CreateTable(bucket []byte) error {
	if err := db.beginOperation(); err != nil {
		return err
	}
	defer db.lifecycle.RUnlock()
	return db.createTable(bucket)
}

func (db *DB) createTable(bucket []byte) error {
	bk, err := badgerEncode(bucket)
	if err != nil {
		return err
	}
	return db.db.Update(func(txn *badger.Txn) error {
		return errors.Wrapf(txn.Set(bk, []byte{}), "failed to create %s/", bucket)
	})
}

// DeleteTable deletes a root or embedded bucket. Returns an error if the
// bucket cannot be found or if the key represents a non-bucket value.
func (db *DB) DeleteTable(bucket []byte) error {
	if err := db.beginOperation(); err != nil {
		return err
	}
	defer db.lifecycle.RUnlock()
	return db.deleteTable(bucket)
}

func (db *DB) deleteTable(bucket []byte) error {
	var tableExists bool
	prefix, err := badgerEncode(bucket)
	if err != nil {
		return err
	}
	deleteKeys := func(keysForDelete [][]byte) error {
		if err := db.db.Update(func(txn *badger.Txn) error {
			for _, key := range keysForDelete {
				tableExists = true
				if err := txn.Delete(key); err != nil {
					return errors.Wrapf(err, "error deleting key %s", key)
				}
			}
			return nil
		}); err != nil {
			return errors.Wrapf(err, "update failed")
		}
		return nil
	}

	collectSize := 1000
	err = db.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.AllVersions = false
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()

		keysForDelete := make([][]byte, collectSize)
		keysCollected := 0
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			key := it.Item().KeyCopy(nil)
			keysForDelete[keysCollected] = key
			keysCollected++
			if keysCollected == collectSize {
				if err := deleteKeys(keysForDelete); err != nil {
					return err
				}
				keysCollected = 0
			}
		}
		if keysCollected > 0 {
			if err := deleteKeys(keysForDelete[:keysCollected]); err != nil {
				return err
			}
		}
		if !tableExists {
			return errors.Wrapf(database.ErrNotFound, "table %s does not exist", bucket)
		}

		return nil
	})
	return err
}

// Compact triggers a value log garbage collection.
func (db *DB) Compact(discardRatio float64) error {
	if err := db.beginOperation(); err != nil {
		return err
	}
	defer db.lifecycle.RUnlock()
	return db.db.RunValueLogGC(discardRatio)
}

// badgerGet is a helper for the Get method.
func badgerGet(txn *badger.Txn, key []byte) ([]byte, error) {
	item, err := txn.Get(key)
	switch {
	case errors.Is(err, badger.ErrKeyNotFound):
		return nil, errors.Wrapf(database.ErrNotFound, "key %s not found", key)
	case err != nil:
		return nil, errors.Wrapf(err, "failed to get key %s", key)
	default:
		val, err := item.ValueCopy(nil)
		if err != nil {
			return nil, errors.Wrap(err, "error accessing value returned by database")
		}
		return val, nil
	}
}

// Get returns the value stored in the given bucked and key.
func (db *DB) Get(bucket, key []byte) (ret []byte, err error) {
	if err := db.beginOperation(); err != nil {
		return nil, err
	}
	defer db.lifecycle.RUnlock()
	bk, err := toBadgerKey(bucket, key)
	if err != nil {
		return nil, errors.Wrapf(err, "error converting %s/%s to badgerKey", bucket, key)
	}
	err = db.db.View(func(txn *badger.Txn) error {
		ret, err = badgerGet(txn, bk)
		return err
	})
	return
}

// Set stores the given value on bucket and key.
func (db *DB) Set(bucket, key, value []byte) error {
	if err := db.beginOperation(); err != nil {
		return err
	}
	defer db.lifecycle.RUnlock()
	bk, err := toBadgerKey(bucket, key)
	if err != nil {
		return errors.Wrapf(err, "error converting %s/%s to badgerKey", bucket, key)
	}
	return db.db.Update(func(txn *badger.Txn) error {
		return errors.Wrapf(txn.Set(bk, value), "failed to set %s/%s", bucket, key)
	})
}

// Del deletes the value stored in the given bucked and key.
func (db *DB) Del(bucket, key []byte) error {
	if err := db.beginOperation(); err != nil {
		return err
	}
	defer db.lifecycle.RUnlock()
	bk, err := toBadgerKey(bucket, key)
	if err != nil {
		return errors.Wrapf(err, "error converting %s/%s to badgerKey", bucket, key)
	}
	return db.db.Update(func(txn *badger.Txn) error {
		return errors.Wrapf(txn.Delete(bk), "failed to delete %s/%s", bucket, key)
	})
}

// List returns the full list of entries in a bucket.
func (db *DB) List(bucket []byte) ([]*database.Entry, error) {
	return db.ListContext(context.Background(), bucket)
}

// ListContext preserves List semantics while observing caller cancellation.
func (db *DB) ListContext(ctx context.Context, bucket []byte) (entries []*database.Entry, err error) {
	if err := database.ValidateContextList(ctx); err != nil {
		return nil, err
	}
	defer func() { entries, err = database.FinishContextList(ctx, entries, err) }()
	if err := db.beginOperation(); err != nil {
		return nil, err
	}
	defer db.lifecycle.RUnlock()
	var tableExists bool
	err = db.db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		prefix, err := badgerEncode(bucket)
		if err != nil {
			return err
		}
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			tableExists = true
			item := it.Item()
			bk := item.KeyCopy(nil)
			if isBadgerTable(bk) {
				continue
			}
			_bucket, key, err := fromBadgerKey(bk)
			if err != nil {
				return errors.Wrapf(err, "error converting from badgerKey %s", bk)
			}
			if !bytes.Equal(_bucket, bucket) {
				return errors.Errorf("bucket names do not match; want %v, but got %v",
					bucket, _bucket)
			}
			v, err := item.ValueCopy(nil)
			if err != nil {
				return errors.Wrap(err, "error retrieving contents from database value")
			}
			entries = append(entries, &database.Entry{
				Bucket: _bucket,
				Key:    key,
				Value:  v,
			})
		}
		if !tableExists {
			return errors.Wrapf(database.ErrNotFound, "bucket %s not found", bucket)
		}
		return nil
	})
	return entries, err
}

// HasAny reports whether a table has a real record, excluding its sentinel.
func (db *DB) HasAny(bucket []byte) (bool, error) {
	if err := db.beginOperation(); err != nil {
		return false, err
	}
	defer db.lifecycle.RUnlock()
	prefix, err := badgerEncode(bucket)
	if err != nil {
		return false, err
	}
	var found bool
	err = db.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			if !isBadgerTable(it.Item().Key()) {
				found = true
				return nil
			}
		}
		return nil
	})
	return found, err
}

// HasOnlyEmptyRoleTable checks every live user key before a new authority
// writes its role. The role table sentinel must be the sole visible key;
// unknown table sentinels and malformed keys are not treated as empty.
func (db *DB) HasOnlyEmptyRoleTable(role []byte) (bool, error) {
	if err := db.beginOperation(); err != nil {
		return false, err
	}
	defer db.lifecycle.RUnlock()
	if len(role) == 0 || len(role) > 255 {
		return false, errors.New("invalid local authority role inspection")
	}
	sentinel, err := badgerEncode(role)
	if err != nil {
		return false, err
	}
	var onlyRole bool
	err = db.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.AllVersions = false
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		it.Rewind()
		if !it.Valid() || !bytes.Equal(it.Item().Key(), sentinel) ||
			it.Item().ValueSize() != 0 {
			return nil
		}
		it.Next()
		onlyRole = !it.Valid()
		return nil
	})
	return onlyRole && err == nil, err
}

// HasNoTablesOrKeys checks the visible user namespace before CreateTable can
// overwrite a table sentinel. It reads no values and stops at the first key.
func (db *DB) HasNoTablesOrKeys() (bool, error) {
	if err := db.beginOperation(); err != nil {
		return false, err
	}
	defer db.lifecycle.RUnlock()
	var empty bool
	err := db.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.AllVersions = false
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		it.Rewind()
		empty = !it.Valid()
		return nil
	})
	return empty && err == nil, err
}

// TableExists reads the exact table sentinel without creating it or loading
// its value. A nonempty sentinel is corrupt, not evidence of a valid table.
func (db *DB) TableExists(bucket []byte) (bool, error) {
	if err := db.beginOperation(); err != nil {
		return false, err
	}
	defer db.lifecycle.RUnlock()
	if !validLocalTableName(bucket) {
		return false, errors.New("invalid local authority table lookup")
	}
	sentinel, err := badgerEncode(bucket)
	if err != nil {
		return false, err
	}
	var exists bool
	err = db.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(sentinel)
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if item.ValueSize() != 0 {
			return errors.New("local authority table sentinel is invalid")
		}
		exists = true
		return nil
	})
	return exists && err == nil, err
}

func validLocalTableName(name []byte) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	for i, c := range name {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' ||
			i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// CmpAndSwap modifies the value at the given bucket and key (to newValue)
// only if the existing (current) value matches oldValue.
func (db *DB) CmpAndSwap(bucket, key, oldValue, newValue []byte) ([]byte, bool, error) {
	if err := db.beginOperation(); err != nil {
		return nil, false, err
	}
	defer db.lifecycle.RUnlock()
	bk, err := toBadgerKey(bucket, key)
	if err != nil {
		return nil, false, err
	}

	badgerTxn := db.db.NewTransaction(true)
	defer badgerTxn.Discard()

	return cmpAndSwapTransaction(badgerTxn, bk, oldValue, newValue)
}

// cmpAndSwapTransaction keeps the comparison and commit in one native snapshot.
// A conflict is a definite refusal; other commit errors remain unclassified.
func cmpAndSwapTransaction(badgerTxn *badger.Txn, bk, oldValue, newValue []byte) ([]byte, bool, error) {
	val, swapped, err := cmpAndSwap(badgerTxn, bk, oldValue, newValue)
	switch {
	case err != nil:
		return nil, false, err
	case swapped:
		if err := badgerTxn.Commit(); err != nil {
			return nil, false, errors.Wrapf(classifyTransactionConflict(err), "failed to commit badger transaction")
		}
		return val, swapped, nil
	default:
		return val, swapped, err
	}
}

func cmpAndSwap(badgerTxn *badger.Txn, bk, oldValue, newValue []byte) ([]byte, bool, error) {
	current, err := badgerGet(badgerTxn, bk)
	// If value does not exist but expected is not nil, then return w/out swapping.
	if err != nil && !database.IsErrNotFound(err) {
		return nil, false, err
	}
	if database.IsErrNotFound(err) != (oldValue == nil) ||
		!bytes.Equal(current, oldValue) {
		return current, false, nil
	}

	if err := badgerTxn.Set(bk, newValue); err != nil {
		return current, false, errors.Wrapf(err, "failed to set %s", bk)
	}
	return newValue, true, nil
}

// Update performs multiple commands on one read-write transaction.
func (db *DB) Update(txn *database.Tx) error {
	return db.updateContext(context.Background(), txn)
}

func (db *DB) updateContext(ctx context.Context, txn *database.Tx) error {
	return db.updateContextClock(ctx, txn, false)
}

func (db *DB) updateContextClock(ctx context.Context, txn *database.Tx, localClock bool) error {
	if err := db.beginOperation(); err != nil {
		return err
	}
	defer db.lifecycle.RUnlock()
	err := db.db.Update(func(badgerTxn *badger.Txn) (err error) {
		for _, q := range txn.Operations {
			if err := ctx.Err(); err != nil {
				return err
			}
			if localClock && (q.Cmd == database.BeforeServerTime || q.Cmd == database.AtOrAfterServerTime || q.Cmd == database.ServerTimeWindow) {
				now := time.Now()
				if !q.TimeCondition(now, now, now) {
					return database.ErrTimeConditionFailed
				}
				continue
			}
			switch q.Cmd {
			case database.CreateTable:
				key, err := badgerEncode(q.Bucket)
				if err != nil {
					return err
				}
				if err := badgerTxn.Set(key, []byte{}); err != nil {
					return err
				}
				continue
			case database.DeleteTable:
				if err := deleteTableInTransaction(ctx, badgerTxn, q.Bucket); err != nil {
					return err
				}
				continue
			}
			bk, err := toBadgerKey(q.Bucket, q.Key)
			if err != nil {
				return err
			}
			switch q.Cmd {
			case database.Get:
				if q.Result, err = badgerGet(badgerTxn, bk); err != nil {
					return errors.Wrapf(err, "failed to get %s/%s", q.Bucket, q.Key)
				}
			case database.Set:
				if err := badgerTxn.Set(bk, q.Value); err != nil {
					return errors.Wrapf(err, "failed to set %s/%s", q.Bucket, q.Key)
				}
			case database.Delete:
				if err = badgerTxn.Delete(bk); err != nil {
					return errors.Wrapf(err, "failed to delete %s/%s", q.Bucket, q.Key)
				}
			case database.CmpAndSwap:
				q.Result, q.Swapped, err = cmpAndSwap(badgerTxn, bk, q.CmpValue, q.Value)
				if err != nil {
					return errors.Wrapf(err, "failed to CmpAndSwap %s/%s", q.Bucket, q.Key)
				}
			case database.CmpOrRollback:
				current, err := badgerGet(badgerTxn, bk)
				if database.IsErrNotFound(err) {
					if q.Value != nil {
						return database.ErrCompareFailed
					}
				} else if err != nil {
					return err
				} else if q.Value == nil || !bytes.Equal(current, q.Value) {
					return database.ErrCompareFailed
				}
			default:
				return database.ErrOpNotSupported
			}
		}
		return ctx.Err()
	})
	return classifyTransactionConflict(err)
}

// toBadgerKey returns the Badger database key using the following algorithm:
// First 2 bytes are the length of the bucket/table name in little endian format,
// followed by the bucket/table name,
// followed by 2 bytes representing the length of the key in little endian format,
// followed by the key.
func toBadgerKey(bucket, key []byte) ([]byte, error) {
	first, err := badgerEncode(bucket)
	if err != nil {
		return nil, err
	}
	second, err := badgerEncode(key)
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

// isBadgerTable returns True if the slice is a badgerTable token, false otherwise.
// badgerTable means that the slice contains only the [size|value] of one section
// of a badgerKey and no remainder. A badgerKey is [buket|key], while a badgerTable
// is only the bucket section.
func isBadgerTable(bk []byte) bool {
	if k, rest := parseBadgerEncode(bk); len(k) > 0 && len(rest) == 0 {
		return true
	}
	return false
}

// fromBadgerKey returns the bucket and key encoded in a BadgerKey.
// See documentation for toBadgerKey.
func fromBadgerKey(bk []byte) ([]byte, []byte, error) {
	bucket, rest := parseBadgerEncode(bk)
	if len(bucket) == 0 || len(rest) == 0 {
		return nil, nil, errors.Errorf("invalid badger key: %v", bk)
	}

	key, rest2 := parseBadgerEncode(rest)
	if len(key) == 0 || len(rest2) != 0 {
		return nil, nil, errors.Errorf("invalid badger key: %v", bk)
	}

	return bucket, key, nil
}

// badgerEncode encodes a byte slice into a section of a BadgerKey.
// See documentation for toBadgerKey.
func badgerEncode(val []byte) ([]byte, error) {
	l := len(val)
	switch {
	case l == 0:
		return nil, errors.Errorf("input cannot be empty")
	case l > 65535:
		return nil, errors.Errorf("length of input cannot be greater than 65535")
	default:
		lb := new(bytes.Buffer)
		if err := binary.Write(lb, binary.LittleEndian, uint16(l)); err != nil {
			return nil, errors.Wrap(err, "error doing binary Write")
		}
		return append(lb.Bytes(), val...), nil
	}
}

func parseBadgerEncode(bk []byte) (value, rest []byte) {
	var (
		keyLen uint16
		start  = uint16(2)
		//nolint:gosec // disable G115
		length = uint16(len(bk))
	)
	if length < start {
		return nil, bk
	}
	// First 2 bytes stores the length of the value.
	if err := binary.Read(bytes.NewReader(bk[:2]), binary.LittleEndian, &keyLen); err != nil {
		return nil, bk
	}
	end := start + keyLen
	switch {
	case length < end:
		return nil, bk
	case length == end:
		return bk[start:end], nil
	default:
		return bk[start:end], bk[end:]
	}
}
