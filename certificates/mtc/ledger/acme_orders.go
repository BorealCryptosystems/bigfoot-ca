// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"
)

const maxACMEOrderRefBytes = 4096

// ACMEOrderRef links a deferred ACME order to one journal request. It carries
// no authorization credential. The ACME database remains the source of truth
// for account ownership, order status and certificate delivery.
type ACMEOrderRef struct {
	// Origin fixes routing; it is required for a family journal.
	Origin        string   `json:"origin,omitempty"`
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
	if j == nil || j.db == nil || !ref.valid() || maxOutstanding <= 0 ||
		ref.Origin != "" && ref.Origin != j.origin {
		return ErrCorrupt
	}
	encoded, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	if len(encoded) > maxACMEOrderRefBytes {
		return ErrLimit
	}
	return j.write(func(tx database.WriteTransaction) error {
		bucket := acmeOrdersBucket
		existingRecord, existingRecordErr := journalRecord(tx, bucket, ref.RequestID[:])
		if existingRecordErr != nil {
			return existingRecordErr
		}
		if old := existingRecord; old != nil {
			if bytes.Equal(old, encoded) {
				return nil
			}
			return ErrConflict
		}
		count := 0
		if err := tx.Scan(bucket, database.ScanOptions{Limit: maxOutstanding}, func(key, value []byte) (bool, error) {
			if len(key) != 32 || len(value) > maxACMEOrderRefBytes {
				return false, ErrCorrupt
			}
			count++
			return true, nil
		}); err != nil {
			return err
		}
		if count >= maxOutstanding {
			return ErrLimit
		}
		return tx.Set(bucket, ref.RequestID[:], encoded)
	})
}

// ACMEOrdersAfter returns at most limit references after the supplied request
// ID in key order. The caller advances the cursor across cycles and starts
// again at zero after the end. It must recheck the ACME database before use.
func (j *Journal) ACMEOrdersAfter(after [32]byte, limit int) ([]ACMEOrderRef, error) {
	if j == nil || j.db == nil || limit <= 0 {
		return nil, ErrCorrupt
	}
	refs := make([]ACMEOrderRef, 0)
	err := j.read(func(tx database.ReadTransaction) error {
		var start []byte
		if after != [32]byte{} {
			// Seek is inclusive; the immediate bytewise successor excludes the
			// existing ID without a limit+1 overflow or duplicate page entry.
			next := after
			incremented := false
			for i := len(next) - 1; i >= 0; i-- {
				next[i]++
				if next[i] != 0 {
					incremented = true
					break
				}
			}
			if !incremented {
				return requireJournalTables(tx, acmeOrdersBucket)
			}
			start = next[:]
		}
		return tx.Scan(acmeOrdersBucket, database.ScanOptions{
			Start: start,
			Limit: limit,
		}, func(key, value []byte) (bool, error) {
			if len(key) != 32 || len(value) > maxACMEOrderRefBytes {
				return false, ErrCorrupt
			}
			var ref ACMEOrderRef
			if err := json.Unmarshal(value, &ref); err != nil || !ref.valid() || !bytes.Equal(key, ref.RequestID[:]) {
				return false, ErrCorrupt
			}
			refs = append(refs, ref)
			return true, nil
		})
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
	err := j.read(func(tx database.ReadTransaction) error {
		bucket := acmeOrdersBucket
		if tableErr := requireJournalTables(tx, bucket); tableErr != nil {
			return tableErr
		}
		value, valueErr := journalRecord(tx, bucket, requestID[:])
		if valueErr != nil {
			return valueErr
		}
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
			return errors.Join(err, ErrCorrupt)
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
	err := j.read(func(tx database.ReadTransaction) error {
		intent, intentErr := journalRecord(tx, intentsBucket, requestID[:])
		if intentErr != nil {
			return intentErr
		}
		payloadPrefix, payloadSize, err := journalPrefix(tx, issuancePayloadBucket, requestID[:], 0)
		if err != nil {
			return err
		}
		if intent == nil && payloadPrefix == nil {
			return nil
		}
		if len(intent) != 8+32 || payloadSize == 0 {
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
	return j.write(func(tx database.WriteTransaction) error {
		bucket := acmeOrdersBucket
		old, oldErr := journalRecord(tx, bucket, ref.RequestID[:])
		if oldErr != nil {
			return oldErr
		}
		if old == nil {
			return nil
		}
		var stored ACMEOrderRef
		if err := json.Unmarshal(old, &stored); err != nil || stored != ref {
			return ErrConflict
		}
		return tx.Del(bucket, ref.RequestID[:])
	})
}
