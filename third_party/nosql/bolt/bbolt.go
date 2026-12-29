//go:build !nobbolt

package bolt

import (
	"bytes"
	"context"
	stderrors "errors"
	"os"
	"time"

	"github.com/pkg/errors"
	"github.com/smallstep/nosql/database"
	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

var boltDBSep = []byte("/")

// DB is a wrapper over bolt.DB,
type DB struct {
	db *bolt.DB
}

type boltBucket interface {
	Bucket(name []byte) *bolt.Bucket
	CreateBucket(name []byte) (*bolt.Bucket, error)
	CreateBucketIfNotExists(name []byte) (*bolt.Bucket, error)
	DeleteBucket(name []byte) error
}

// Open opens or creates a DB database in the given path.
func (db *DB) Open(dataSourceName string, opt ...database.Option) (err error) {
	opts := &database.Options{}
	for _, o := range opt {
		if err := o(opts); err != nil {
			return err
		}
	}
	if opts.MaxOpenConns != 0 {
		return errors.Wrap(database.ErrOpNotSupported, "connection pool limits require a shared store")
	}
	openOptions := &bolt.Options{Timeout: 5 * time.Second}
	if file := opts.File; file != nil {
		if file.LockTimeout <= 0 {
			return database.ErrInvalidTransaction
		}
		openOptions.ReadOnly = file.ReadOnly
		openOptions.Timeout = file.LockTimeout
		openOptions.OpenFile = func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if file.ExistingOnly {
				flags &^= os.O_CREATE
			}
			if file.OpenFile != nil {
				return file.OpenFile(name, flags, mode)
			}
			return os.OpenFile(name, flags, mode)
		}
	}
	db.db, err = bolt.Open(dataSourceName, 0600, openOptions)
	return errors.WithStack(err)
}

// Close closes the DB database.
func (db *DB) Close() error {
	return errors.WithStack(db.db.Close())
}

// CreateTable creates a bucket or an embedded bucket if it does not exists.
func (db *DB) CreateTable(bucket []byte) error {
	return db.db.Update(func(tx *bolt.Tx) error {
		return db.createBucket(tx, bucket)
	})
}

// DeleteTable deletes a root or embedded bucket. Returns an error if the
// bucket cannot be found or if the key represents a non-bucket value.
func (db *DB) DeleteTable(bucket []byte) error {
	return db.db.Update(func(tx *bolt.Tx) error {
		return db.deleteBucket(tx, bucket)
	})
}

// Get returns the value stored in the given bucked and key.
func (db *DB) Get(bucket, key []byte) (ret []byte, err error) {
	err = db.db.View(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		ret = b.Get(key)
		if ret == nil {
			return database.ErrNotFound
		}
		// Make sure to return a copy as ret is only valid during the
		// transaction.
		ret = cloneBytes(ret)
		return nil
	})
	return
}

// Set stores the given value on bucket and key.
func (db *DB) Set(bucket, key, value []byte) error {
	return db.db.Update(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		return errors.WithStack(b.Put(key, value))
	})
}

// Del deletes the value stored in the given bucked and key.
func (db *DB) Del(bucket, key []byte) error {
	return db.db.Update(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		return errors.WithStack(b.Delete(key))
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
	err = db.db.View(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return errors.Wrap(err, "getBucket failed")
		}

		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			entries = append(entries, &database.Entry{
				Bucket: bucket,
				Key:    cloneBytes(k),
				Value:  cloneBytes(v),
			})
		}
		return nil
	})
	return entries, err
}

// HasAny reports whether a bucket has at least one record without loading its
// contents. It is used when deciding whether an authority store is new.
func (db *DB) HasAny(bucket []byte) (bool, error) {
	var found bool
	err := db.db.View(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		key, _ := b.Cursor().First()
		found = key != nil
		return nil
	})
	return found, err
}

// HasOnlyEmptyRoleTable checks the complete root namespace before a new
// authority writes its role. A caller has already created the role bucket;
// even an unknown empty bucket means this is not a new store.
func (db *DB) HasOnlyEmptyRoleTable(role []byte) (bool, error) {
	if db == nil || db.db == nil || len(role) == 0 || len(role) > 255 {
		return false, errors.New("invalid local authority role inspection")
	}
	unexpected := errors.New("unexpected local authority bucket")
	seen := false
	err := db.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
			if seen || !bytes.Equal(name, role) || bucket == nil {
				return unexpected
			}
			seen = true
			key, _ := bucket.Cursor().First()
			if key != nil {
				return unexpected
			}
			return nil
		})
	})
	if errors.Is(err, unexpected) {
		return false, nil
	}
	return seen && err == nil, err
}

// HasNoTablesOrKeys checks the root namespace before the first table is
// created. It stops at the first bucket, including an empty unknown bucket.
func (db *DB) HasNoTablesOrKeys() (bool, error) {
	if db == nil || db.db == nil {
		return false, errors.New("local authority store is unavailable")
	}
	occupied := errors.New("local authority store contains a bucket")
	err := db.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(_ []byte, _ *bolt.Bucket) error {
			return occupied
		})
	})
	if errors.Is(err, occupied) {
		return false, nil
	}
	return err == nil, err
}

// TableExists reads one exact root bucket without creating or populating it.
func (db *DB) TableExists(bucket []byte) (bool, error) {
	if db == nil || db.db == nil || !validLocalTableName(bucket) {
		return false, errors.New("invalid local authority table lookup")
	}
	var exists bool
	err := db.db.View(func(tx *bolt.Tx) error {
		exists = tx.Bucket(bucket) != nil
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
func (db *DB) CmpAndSwap(bucket, key, oldValue, newValue []byte) (value []byte, swapped bool, err error) {
	boltTx, err := db.db.Begin(true)
	if err != nil {
		return nil, false, errors.Wrap(err, "error creating Bolt transaction")
	}
	// Every path owns this transaction until commit or rollback. In particular,
	// a missing bucket must not leave the database's writer lock held.
	defer func() {
		rollbackErr := boltTx.Rollback()
		if rollbackErr != nil && !errors.Is(rollbackErr, berrors.ErrTxClosed) {
			value, swapped = nil, false
			err = stderrors.Join(err, errors.Wrap(rollbackErr, "failed to rollback CmpAndSwap transaction"))
		}
	}()

	boltBucket := boltTx.Bucket(bucket)
	if boltBucket == nil {
		return nil, false, errors.Errorf("failed to get bucket %s", bucket)
	}

	value, swapped, err = cmpAndSwap(boltBucket, key, oldValue, newValue)
	if err != nil {
		return nil, false, err
	}
	if swapped {
		if err := boltTx.Commit(); err != nil {
			return nil, false, errors.Wrap(err, "failed to commit bbolt transaction")
		}
	}
	return value, swapped, nil
}

func cmpAndSwap(boltBucket *bolt.Bucket, key, oldValue, newValue []byte) ([]byte, bool, error) {
	current := boltBucket.Get(key)
	if (current == nil) != (oldValue == nil) || !bytes.Equal(current, oldValue) {
		return cloneBytes(current), false, nil
	}

	if err := boltBucket.Put(key, newValue); err != nil {
		return nil, false, errors.Wrapf(err, "failed to set key %s", key)
	}
	return newValue, true, nil
}

// Update performs multiple commands on one read-write transaction.
func (db *DB) Update(tx *database.Tx) error {
	return db.update(context.Background(), tx, false)
}

// UpdateWithClock enables time predicates only for callers that explicitly
// accept the local writer clock. Update retains its SQL-only predicate refusal.
func (db *DB) UpdateWithClock(tx *database.Tx) error {
	return db.update(context.Background(), tx, true)
}

func (db *DB) update(ctx context.Context, tx *database.Tx, localClock bool) (err error) {
	// A closed native handle cannot begin or commit this transaction. Preserve
	// its native cause while exposing the common nosql no-write refusal.
	defer func() {
		if stderrors.Is(err, berrors.ErrDatabaseNotOpen) {
			err = stderrors.Join(database.ErrTransactionClosed, err)
		}
	}()
	return db.db.Update(func(boltTx *bolt.Tx) (err error) {
		var b *bolt.Bucket
		for _, q := range tx.Operations {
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
			// create or delete buckets
			switch q.Cmd {
			case database.CreateTable:
				err = db.createBucket(boltTx, q.Bucket)
				if err != nil {
					return err
				}
				continue
			case database.DeleteTable:
				err = db.deleteBucket(boltTx, q.Bucket)
				if err != nil {
					return err
				}
				continue
			}

			// For other operations, get bucket and perform operation
			b = boltTx.Bucket(q.Bucket)
			if b == nil {
				return database.ErrNotFound
			}

			switch q.Cmd {
			case database.Get:
				ret := b.Get(q.Key)
				if ret == nil {
					return errors.WithStack(database.ErrNotFound)
				}
				q.Result = cloneBytes(ret)
			case database.Set:
				if err = b.Put(q.Key, q.Value); err != nil {
					return errors.WithStack(err)
				}
			case database.Delete:
				if err = b.Delete(q.Key); err != nil {
					return errors.WithStack(err)
				}
			case database.CmpAndSwap:
				q.Result, q.Swapped, err = cmpAndSwap(b, q.Key, q.CmpValue, q.Value)
				if err != nil {
					return errors.Wrapf(err, "failed to execute CmpAndSwap on %s/%s", q.Bucket, q.Key)
				}
			case database.CmpOrRollback:
				current := b.Get(q.Key)
				if q.Value == nil {
					if current != nil {
						return database.ErrCompareFailed
					}
				} else if current == nil || !bytes.Equal(current, q.Value) {
					return database.ErrCompareFailed
				}
			default:
				return errors.Errorf("operation '%s' is not supported", q.Cmd)
			}
		}
		return ctx.Err()
	})
}

// getBucket returns the bucket supporting nested buckets, nested buckets are
// bucket names separated by '/'.
func (db *DB) getBucket(tx *bolt.Tx, name []byte) (b *bolt.Bucket, err error) {
	buckets := bytes.Split(name, boltDBSep)
	for i, n := range buckets {
		if i == 0 {
			b = tx.Bucket(n)
		} else {
			b = b.Bucket(n)
		}
		if b == nil {
			return nil, database.ErrNotFound
		}
	}
	return
}

// createBucket creates a bucket or a nested bucket in the given transaction.
func (db *DB) createBucket(tx *bolt.Tx, name []byte) (err error) {
	b := boltBucket(tx)
	buckets := bytes.Split(name, boltDBSep)
	for _, name := range buckets {
		b, err = b.CreateBucketIfNotExists(name)
		if err != nil {
			return errors.WithStack(err)
		}
	}
	return
}

// deleteBucket deletes a bucket or a nested bucked in the given transaction.
func (db *DB) deleteBucket(tx *bolt.Tx, name []byte) (err error) {
	b := boltBucket(tx)
	buckets := bytes.Split(name, boltDBSep)
	last := len(buckets) - 1
	for i := 0; i < last; i++ {
		if buck := b.Bucket(buckets[i]); buck == nil {
			return errors.Wrapf(database.ErrNotFound, "bucket %s does not exist", bytes.Join(buckets[0:i+1], boltDBSep))
		}
	}
	err = b.DeleteBucket(buckets[last])
	if errors.Is(err, berrors.ErrBucketNotFound) {
		return errors.Wrapf(database.ErrNotFound, "bucket %s does not exist", name)
	}
	return
}

// cloneBytes returns a copy of a given slice.
func cloneBytes(v []byte) []byte {
	var clone = make([]byte, len(v))
	copy(clone, v)
	return clone
}
