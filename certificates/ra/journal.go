// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/smallstep/nosql/database"
	bolt "go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

var (
	table          = []byte("bigfoot_authority_role_v1")
	roleKey        = []byte("authority")
	headKey        = []byte("ra1:head")
	pendingKey     = []byte("ra1:prepared")
	certificates   = []byte("x509_certs")
	attribution    = []byte("x509_certs_data")
	revoked        = []byte("revoked_x509_certs")
	errUnavailable = errors.New("RA journal unavailable")
	errConflict    = errors.New("RA operation conflict")
	errUnknown     = errors.New("unknown RA operation")
	errDenied      = errors.New("RA authorization denied")
)

func operation(id string) []byte { return []byte("ra1:o:" + id) }
func owner(serial string) []byte { return []byte("ra1:s:" + serial) }
func used(digest string) []byte  { return []byte("ra1:j:" + digest) }

type phase string

const (
	reserved phase = "reserved"
	engaged  phase = "engaged"
	complete phase = "complete"
)

type record struct {
	Routed       *routeEvidence `json:"routed,omitempty"`
	Receipt      Receipt        `json:"receipt"`
	Phase        phase          `json:"phase"`
	Reservation  string         `json:"reservation,omitempty"`
	TokenHash    string         `json:"tokenHash"`
	PolicyHash   string         `json:"policySHA256,omitempty"`
	ApprovalHash string         `json:"approvalSHA256,omitempty"`
}

type head struct {
	Authority   string `json:"authority"`
	Generation  string `json:"generation"`
	Provisioner string `json:"provisioner"`
	Count       int    `json:"count"`
}

type intent struct {
	Next   head   `json:"next"`
	ID     string `json:"id"`
	Digest string `json:"digest"`
}

type journal struct {
	store    *db.DB
	cfg      *config.RAOperationsConfig
	identity string
	role     []byte
	local    bool
}

func randomID() string {
	var data [32]byte
	rand.Read(data[:])
	return encoding.EncodeToString(data[:])
}

func encode(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > MaxReceipt {
		return nil, errUnavailable
	}
	return data, nil
}

// Initialize is an offline, one-way upgrade of an existing classical authority.
// A partial upgrade never silently reuses or truncates an existing witness.
func Initialize(store *db.DB, cfg *config.Config, previous, next []byte) error {
	if store == nil || cfg == nil || cfg.RAOperations == nil || cfg.ValidateRAOperations() != nil || len(previous) == 0 || len(next) == 0 || bytes.Equal(previous, next) {
		return errUnavailable
	}
	path := cfg.RAOperations.Witness
	parent, err := maintenancecli.PrivateOutputParent(path)
	if err != nil {
		return errUnavailable
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return errUnavailable
	}
	private := maintenancecli.PrivateOpenFile(f)
	if f.Close() != nil || !private || !maintenancecli.SamePrivateOutputParent(path, parent) {
		return errUnavailable
	}
	w, err := openWitness(path, true, true)
	if err != nil {
		return errUnavailable
	}
	h, err := encode(head{Authority: cfg.AuthorityConfig.AuthorityID, Generation: randomID(), Provisioner: cfg.RAOperations.Provisioner})
	if err == nil {
		err = w.Update(func(tx *bolt.Tx) error {
			b, e := tx.CreateBucket(table)
			if e != nil {
				return e
			}
			return b.Put(headKey, h)
		})
	}
	if closeErr := w.Close(); err != nil || closeErr != nil {
		return errUnavailable
	}
	tx := new(database.Tx)
	tx.Cmp(table, roleKey, previous)
	tx.Cmp(table, headKey, nil)
	tx.Set(table, roleKey, next)
	tx.Set(table, headKey, h)
	if store.Update(tx) != nil {
		return errUnavailable
	}
	return nil
}

// Open only the existing, owner-private file. A read-only observer never
// initializes a witness, repairs a pending transition or extends a reservation.
func (j *journal) withWitness(write bool, fn func(*bolt.DB) error) (out error) {
	w, err := openWitness(j.cfg.Witness, write, false)
	if err != nil {
		return errUnavailable
	}
	defer func() {
		if w.Close() != nil {
			out = errUnavailable
		}
	}()
	return fn(w)
}

func openWitness(path string, write, creating bool) (*bolt.DB, error) {
	parent, err := maintenancecli.PrivateOutputParent(path)
	if err != nil {
		return nil, errUnavailable
	}
	stat, err := witnessIdentity(path, creating)
	if err != nil {
		return nil, errUnavailable
	}
	return openCheckedWitness(path, write, stat, parent)
}

func witnessIdentity(path string, creating bool) (os.FileInfo, error) {
	stat, err := os.Lstat(path)
	// On Windows Lstat may defer looking up the file ID until SameFile.
	// Resolve it before opening the database, including for a new witness.
	if err != nil || !stat.Mode().IsRegular() || (!creating && stat.Size() == 0) || !os.SameFile(stat, stat) {
		return nil, errUnavailable
	}
	return stat, nil
}

func openCheckedWitness(path string, write bool, stat, parent os.FileInfo) (*bolt.DB, error) {
	w, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: !write, Timeout: time.Second, OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
		f, e := os.OpenFile(name, flags&^os.O_CREATE, mode)
		if e != nil {
			return nil, errUnavailable
		}
		opened, e := f.Stat()
		if e != nil || !os.SameFile(stat, opened) || !maintenancecli.PrivateOpenFile(f) || !maintenancecli.SamePrivateOutputParent(path, parent) {
			return nil, errors.Join(errUnavailable, f.Close())
		}
		return f, nil
	}})
	if err != nil {
		return nil, errUnavailable
	}
	return w, nil
}

func (j *journal) check(b *bolt.Bucket) (head, *intent, error) {
	var h head
	if b == nil || rajson.Decode(b.Get(headKey), &h) != nil || h.Authority != j.identity || h.Provisioner != j.cfg.Provisioner || h.Count < 0 || h.Count > j.cfg.MaxOperations {
		return h, nil, errUnavailable
	}
	if _, e := octets(h.Generation); e != nil {
		return h, nil, errUnavailable
	}
	role, e := j.store.GetBounded(table, roleKey, 4096)
	if e != nil || !bytes.Equal(role, j.role) {
		return h, nil, errUnavailable
	}
	main, e := j.store.GetBounded(table, headKey, 4096)
	if e != nil {
		return h, nil, errUnavailable
	}
	if bytes.Equal(main, b.Get(headKey)) {
		return h, nil, nil
	}
	var p intent
	if rajson.Decode(b.Get(pendingKey), &p) != nil || p.Next.Authority != h.Authority || p.Next.Provisioner != h.Provisioner || p.Next.Count < h.Count || p.Next.Count > h.Count+1 {
		return h, nil, errUnavailable
	}
	expected, e := encode(p.Next)
	if e != nil || !bytes.Equal(main, expected) {
		return h, nil, errUnavailable
	}
	data, e := j.store.GetBounded(table, operation(p.ID), MaxReceipt)
	if e != nil || Fingerprint(data) != p.Digest {
		return h, nil, errUnavailable
	}
	return p.Next, &p, nil
}

func finish(b *bolt.Bucket, p *intent) error {
	if p != nil {
		raw, e := encode(p.Next)
		if e != nil {
			return e
		}
		if e = b.Put(headKey, raw); e != nil {
			return e
		}
		if e = b.Put(operation(p.ID), []byte(p.Digest)); e != nil {
			return e
		}
	}
	return b.Delete(pendingKey)
}

func (j *journal) read(id string) (record, error) {
	var rec record
	e := j.withWitness(false, func(w *bolt.DB) error {
		return w.View(func(tx *bolt.Tx) error {
			b := tx.Bucket(table)
			_, p, e := j.check(b)
			if e != nil {
				return e
			}
			fingerprint := b.Get(operation(id))
			if p != nil && p.ID == id {
				fingerprint = []byte(p.Digest)
			}
			data, e := j.store.GetBounded(table, operation(id), MaxReceipt)
			if database.IsErrNotFound(e) && fingerprint == nil {
				return errUnknown
			}
			if e != nil || Fingerprint(data) != string(fingerprint) || decodeRecord(data, &rec) != nil || rec.Receipt.ID != id || rec.Receipt.Authority != j.identity {
				return errUnavailable
			}
			return nil
		})
	})
	return rec, e
}

type transaction func(*database.Tx) error

// move takes the independent file lock before the primary CAS. The prepared
// record is synced first. Either primary generation can be reconciled without
// replaying a business operation. No signer is released on a failed CAS.
func (j *journal) move(old *record, next record, apply transaction) error {
	data, e := encode(next)
	if e != nil {
		return e
	}
	var before []byte
	if old != nil {
		before, e = encode(old)
		if e != nil || old.Receipt.ID != next.Receipt.ID {
			return errUnavailable
		}
	}
	key := operation(next.Receipt.ID)
	return j.withWitness(true, func(w *bolt.DB) error {
		var expected, updated []byte
		var p intent
		err := w.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(table)
			h, prior, e := j.check(b)
			if e != nil {
				return e
			}
			if e = finish(b, prior); e != nil {
				return errUnavailable
			}
			stored := b.Get(key)
			if old == nil && stored != nil {
				return errConflict
			}
			if old != nil && string(stored) != Fingerprint(before) {
				return errConflict
			}
			expected = bytes.Clone(b.Get(headKey))
			if old == nil {
				if h.Count >= j.cfg.MaxOperations {
					return errUnavailable
				}
				h.Count++
			}
			h.Generation = randomID()
			updated, e = encode(h)
			if e != nil {
				return e
			}
			p = intent{Next: h, ID: next.Receipt.ID, Digest: Fingerprint(data)}
			raw, e := encode(p)
			if e != nil {
				return e
			}
			return b.Put(pendingKey, raw)
		})
		if err != nil {
			return err
		}
		tx := new(database.Tx)
		tx.Cmp(table, roleKey, j.role)
		tx.Cmp(table, headKey, expected)
		tx.Cmp(table, key, before)
		if err = apply(tx); err != nil {
			return err
		}
		tx.Set(table, key, data)
		tx.Set(table, headKey, updated)
		if j.local {
			timed, ok := j.store.DB.(interface{ UpdateWithClock(*database.Tx) error })
			if !ok {
				return errUnavailable
			}
			err = timed.UpdateWithClock(tx)
		} else {
			err = j.store.Update(tx)
		}
		if errors.Is(err, database.ErrCompareFailed) {
			return errConflict
		}
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return errDenied
		}
		// Even if the acknowledgement was lost, require the exact new generation
		// and receipt before confirming a transition.
		return w.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(table)
			_, committed, checkErr := j.check(b)
			if checkErr != nil || committed == nil || *committed != p {
				return errUnavailable
			}
			return finish(b, committed)
		})
	})
}

// CloseReservation only closes the first revision, before any engagement.
// Callers must hold offline operator authority and name the exact intention.
func CloseReservation(store *db.DB, cfg *config.Config, id, owner, digest string) error {
	if cfg == nil || cfg.RAOperations == nil || cfg.ValidateRAOperations() != nil || store == nil {
		return errDenied
	}
	if _, e := octets(id); e != nil {
		return errRequest
	}
	if _, e := octets(digest); e != nil {
		return errRequest
	}
	role, e := store.GetBounded(table, roleKey, 4096)
	if e != nil {
		return errUnavailable
	}
	j := journal{store: store, cfg: cfg.RAOperations, identity: cfg.AuthorityConfig.AuthorityID, role: role, local: cfg.DB.Type == "bbolt"}
	if e = j.audit(); e != nil {
		return errUnavailable
	}
	r, e := j.read(id)
	if e != nil {
		return e
	}
	if r.Phase != reserved || r.Receipt.State != "PENDING" || r.Receipt.Revision != 1 ||
		r.Receipt.Owner != owner || r.Receipt.Digest != digest || r.Receipt.Provisioner != j.cfg.Provisioner {
		return errDenied
	}
	if e = j.reject(r); e != nil {
		return e
	}
	out, e := j.read(id)
	if e != nil || out.Receipt.State != "REJECTED" || out.Receipt.Revision != 2 {
		return errUnavailable
	}
	return nil
}
