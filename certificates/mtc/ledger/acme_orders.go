// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/json"

	"go.etcd.io/bbolt"
)

const maxACMEOrderRefBytes = 4096

// ACMEOrderRef links a deferred ACME order to one journal request. It carries
// no authorization credential. The ACME database remains the source of truth
// for account ownership, order status and certificate delivery.
type ACMEOrderRef struct {
	RequestID     [32]byte `json:"requestID"`
	CSRHash       [32]byte `json:"csrHash"`
	OrderID       string   `json:"orderID"`
	AccountID     string   `json:"accountID"`
	ProvisionerID string   `json:"provisionerID"`
}

func (ref ACMEOrderRef) valid() bool {
	return ref.RequestID != [32]byte{} && ref.CSRHash != [32]byte{} &&
		ref.OrderID != "" && ref.AccountID != "" && ref.ProvisionerID != ""
}

// BindACMEOrder stores a durable lookup before the journal append. A crash
// before append leaves an ACME order ready for a client retry; after append,
// the supervised completion loop can find it without client polling.
// maxOutstanding is a configured cap, not a preallocation.
func (j *Journal) BindACMEOrder(ref ACMEOrderRef, maxOutstanding int) error {
	if j == nil || j.db == nil || !ref.valid() || maxOutstanding <= 0 {
		return ErrCorrupt
	}
	encoded, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	return j.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(acmeOrdersBucket)
		if old := bucket.Get(ref.RequestID[:]); old != nil {
			if bytes.Equal(old, encoded) {
				return nil
			}
			return ErrConflict
		}
		if bucket.Stats().KeyN >= maxOutstanding {
			return ErrLimit
		}
		return bucket.Put(ref.RequestID[:], encoded)
	})
}

// ACMEOrdersAfter returns at most limit references after the supplied request
// ID in key order. The caller advances the cursor across cycles and starts
// again at zero after the end. It must recheck the ACME database before use.
func (j *Journal) ACMEOrdersAfter(after [32]byte, limit int) ([]ACMEOrderRef, error) {
	if j == nil || j.db == nil || limit <= 0 {
		return nil, ErrCorrupt
	}
	refs := make([]ACMEOrderRef, 0, limit)
	err := j.db.View(func(tx *bbolt.Tx) error {
		cursor := tx.Bucket(acmeOrdersBucket).Cursor()
		var key, value []byte
		if after == [32]byte{} {
			key, value = cursor.First()
		} else {
			key, value = cursor.Seek(after[:])
			if bytes.Equal(key, after[:]) {
				key, value = cursor.Next()
			}
		}
		for ; key != nil && len(refs) < limit; key, value = cursor.Next() {
			if len(key) != 32 {
				return ErrCorrupt
			}
			var ref ACMEOrderRef
			if err := json.Unmarshal(value, &ref); err != nil || !ref.valid() ||
				!bytes.Equal(key, ref.RequestID[:]) {
				return ErrCorrupt
			}
			refs = append(refs, ref)
		}
		return nil
	})
	return refs, err
}

// ACMEOrderByRequestID performs one bounded lookup. The binding is a locator,
// never evidence that the account or order remains authorized in ACME SQL.
func (j *Journal) ACMEOrderByRequestID(requestID [32]byte) (
	ACMEOrderRef, bool, error,
) {
	if j == nil || j.db == nil || requestID == [32]byte{} {
		return ACMEOrderRef{}, false, ErrCorrupt
	}
	var ref ACMEOrderRef
	var found bool
	err := j.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(acmeOrdersBucket)
		if bucket == nil {
			return ErrCorrupt
		}
		value := bucket.Get(requestID[:])
		if value == nil {
			return nil
		}
		if len(value) == 0 || len(value) > maxACMEOrderRefBytes {
			return ErrCorrupt
		}
		if err := json.Unmarshal(value, &ref); err != nil ||
			!ref.valid() || ref.RequestID != requestID {
			return ErrCorrupt
		}
		canonical, err := json.Marshal(ref)
		if err != nil || !bytes.Equal(canonical, value) {
			return ErrCorrupt
		}
		found = true
		return nil
	})
	return ref, found, err
}

// ACMEOrderSubmitted distinguishes an authorized but unappended reservation
// from an entry durably committed with its completion payload.
func (j *Journal) ACMEOrderSubmitted(requestID [32]byte) (bool, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} {
		return false, ErrCorrupt
	}
	var submitted bool
	err := j.db.View(func(tx *bbolt.Tx) error {
		intent := tx.Bucket(intentsBucket).Get(requestID[:])
		payload := tx.Bucket(issuancePayloadBucket).Get(requestID[:])
		if intent == nil && payload == nil {
			return nil
		}
		if len(intent) != 8+32 || len(payload) == 0 {
			return ErrCorrupt
		}
		submitted = true
		return nil
	})
	return submitted, err
}

// ForgetACMEOrder removes only the exact completed or invalidated binding.
func (j *Journal) ForgetACMEOrder(ref ACMEOrderRef) error {
	if j == nil || j.db == nil || !ref.valid() {
		return ErrCorrupt
	}
	return j.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(acmeOrdersBucket)
		old := bucket.Get(ref.RequestID[:])
		if old == nil {
			return nil
		}
		var stored ACMEOrderRef
		if err := json.Unmarshal(old, &stored); err != nil || stored != ref {
			return ErrConflict
		}
		return bucket.Delete(ref.RequestID[:])
	})
}
