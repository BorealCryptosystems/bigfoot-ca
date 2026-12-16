// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

// OfflinePoPDiagnosis is a bounded summary of one order under exclusive
// ownership of both databases. StateHash binds the read records, including
// their exact bytes; the summary never contains certificate or proof bytes.
type OfflinePoPDiagnosis struct {
	OrderID          string
	Phase            string
	OrderStatus      acme.Status
	AccountStatus    acme.Status
	Serial           string
	DERHash          [sha256.Size]byte
	AuthorityStored  bool
	ACMEPublished    bool
	AuthorityRevoked bool
	Action           string
	StateHash        [sha256.Size]byte
}

// DiagnoseOfflinePoP makes no mutation. Its caller must already own the
// physical ACME and authority databases exclusively; it must not infer an
// absent certificate from an unreadable store. An incident without a proven
// published certificate is deliberately diagnostic only.
func (db *DB) DiagnoseOfflinePoP(ctx context.Context, authority *authoritydb.DB,
	orderID string, now time.Time,
) (*OfflinePoPDiagnosis, error) {
	if db == nil || authority == nil || ctx == nil || ctx.Err() != nil ||
		orderID == "" || now.IsZero() || db.popCapacity <= 0 {
		return nil, errors.New("invalid offline PoP diagnosis request")
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	return db.diagnoseOfflinePoPLocked(ctx, authority, orderID, now)
}

func (db *DB) diagnoseOfflinePoPLocked(ctx context.Context,
	authority *authoritydb.DB, orderID string, now time.Time,
) (*OfflinePoPDiagnosis, error) {
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil || order.PoP == nil || !order.PoP.Valid() {
		return nil, errors.New("offline PoP order is absent or invalid")
	}
	account, err := db.getDBAccount(ctx, order.AccountID)
	if err != nil {
		return nil, errors.New("offline PoP account is unavailable")
	}
	result := &OfflinePoPDiagnosis{
		OrderID: orderID, OrderStatus: order.Status,
		AccountStatus: account.Status, Action: "conserve",
	}
	h := sha256.New()
	for _, record := range []struct {
		table []byte
		key   string
	}{
		{orderTable, orderID},
		{accountTable, order.AccountID},
		{popMetadataTable, "slotCapacity"},
		{popMetadataTable, "generation"},
		{popMetadataTable, popIndexKey},
		{popTraceTable, orderID},
		{popTraceDERTable, orderID},
	} {
		if _, _, err := db.hashOfflineRecord(h, record.table,
			record.key); err != nil {
			return nil, err
		}
	}
	for _, id := range order.AuthorizationIDs {
		if _, _, err := db.hashOfflineRecord(h, authzTable, id); err != nil {
			return nil, err
		}
		authorization, err := db.getDBAuthz(ctx, id)
		if err != nil {
			return nil, errors.New("offline PoP authorization is unavailable")
		}
		for _, challengeID := range authorization.ChallengeIDs {
			if _, _, err := db.hashOfflineRecord(h, challengeTable,
				challengeID); err != nil {
				return nil, err
			}
		}
	}
	trace, traceErr := db.readPoPTrace(orderID)
	if traceErr != nil && !nosql.IsErrNotFound(traceErr) {
		return nil, traceErr
	}
	if traceErr == nil {
		if trace.AccountID != order.AccountID ||
			trace.ProvisionerID != order.ProvisionerID ||
			trace.Slot >= db.popCapacity {
			return nil, errors.New("offline PoP trace ownership is inconsistent")
		}
		result.Phase = string(trace.Phase)
		result.Serial = trace.Serial
		result.DERHash = trace.DERHash
		if _, _, err := db.hashOfflineRecord(h, popActiveTable,
			string(popSlotKey(trace.Slot))); err != nil {
			return nil, err
		}
	}
	if _, _, err := db.hashOfflineRecord(h, popAccountActiveTable,
		order.AccountID); err != nil {
		return nil, err
	}
	certificateID := "pop-" + orderID
	directRecord, directPresent, err := db.hashOfflineRecord(h,
		certTable, certificateID)
	if err != nil {
		return nil, err
	}
	if trace != nil && trace.Serial != "" {
		chain, err := db.readPoPSignedChain(orderID, trace, order)
		if err != nil {
			return nil, err
		}
		leaf := chain[0]
		serialRecord, present, err := db.hashOfflineRecord(h,
			certBySerialTable, trace.Serial)
		if err != nil {
			return nil, err
		}
		if directPresent != present {
			return nil, errors.New("offline PoP certificate and serial index differ")
		}
		if present {
			var serial dbSerial
			if err := json.Unmarshal(serialRecord, &serial); err != nil ||
				serial.Serial != trace.Serial ||
				serial.CertificateID != certificateID || len(directRecord) == 0 {
				return nil, errors.New("offline PoP serial index is inconsistent")
			}
			certificate, err := db.GetCertificate(ctx, serial.CertificateID)
			if err != nil || certificate.Leaf == nil ||
				certificate.AccountID != order.AccountID ||
				certificate.OrderID != orderID ||
				!bytes.Equal(certificate.Leaf.Raw, leaf.Raw) {
				return nil, errors.New("offline PoP published certificate differs")
			}
			result.ACMEPublished = true
		}
		stored, err := authority.GetCertificate(trace.Serial)
		switch {
		case err == nil:
			if stored == nil || !bytes.Equal(stored.Raw, leaf.Raw) {
				return nil, errors.New("offline PoP authority serial differs")
			}
			result.AuthorityStored = true
			hashOfflineBytes(h, []byte("authority-certificate"), stored.Raw)
			data, err := authority.GetCertificateData(trace.Serial)
			if err != nil || data == nil || data.Provisioner == nil ||
				data.Provisioner.ID != order.ProvisionerID {
				return nil, errors.New("offline PoP authority provenance differs")
			}
			encoded, err := json.Marshal(data)
			if err != nil {
				return nil, err
			}
			hashOfflineBytes(h, []byte("authority-provenance"), encoded)
		case nosql.IsErrNotFound(err):
			hashOfflineBytes(h, []byte("authority-certificate"), nil)
		default:
			return nil, errors.New("offline PoP authority certificate is unreadable")
		}
		revoked, err := authority.IsRevoked(trace.Serial)
		if err != nil {
			return nil, errors.New("offline PoP revocation state is unreadable")
		}
		result.AuthorityRevoked = revoked
		if revoked {
			hashOfflineBytes(h, []byte("authority-revoked"), []byte{1})
		} else {
			hashOfflineBytes(h, []byte("authority-revoked"), []byte{0})
		}
	}
	if trace != nil {
		switch trace.Phase {
		case popTraceReserved:
			if order.Status == acme.StatusProcessing &&
				account.Status == acme.StatusValid && !directPresent {
				result.Action = "invalidate-reserved"
			}
		case popTraceSigned, popTraceStored:
			if order.Status == acme.StatusProcessing &&
				account.Status == acme.StatusValid &&
				now.Before(order.ExpiresAt) &&
				!result.AuthorityRevoked && !result.ACMEPublished {
				result.Action = "recover-signed"
			}
		case popTraceIncident:
			if result.AuthorityStored && result.ACMEPublished &&
				!result.AuthorityRevoked {
				result.Action = "release-published-incident"
			}
		}
	}
	copy(result.StateHash[:], h.Sum(nil))
	return result, nil
}

func (db *DB) hashOfflineRecord(h hash.Hash, table []byte,
	key string,
) ([]byte, bool, error) {
	value, err := db.db.Get(table, []byte(key))
	hashOfflineBytes(h, []byte("table"), table)
	hashOfflineBytes(h, []byte("key"), []byte(key))
	if nosql.IsErrNotFound(err) {
		hashOfflineBytes(h, []byte("record"), []byte{0})
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	hashOfflineBytes(h, []byte("record"), append([]byte{1}, value...))
	return value, true, nil
}

func hashOfflineBytes(h hash.Hash, key, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(key)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(key)
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(value)
}
