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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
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
// authority record is deliberately diagnostic only.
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
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil || order.PoP == nil || !order.PoP.Valid() {
		return nil, errors.New("offline PoP order is absent or invalid")
	}
	account, err := db.getPoPDBAccount(ctx, order.AccountID)
	if err != nil {
		return nil, errors.New("offline PoP account is unavailable")
	}
	result := &OfflinePoPDiagnosis{
		OrderID: orderID, OrderStatus: order.Status,
		AccountStatus: account.Status, Action: "conserve",
	}
	if len(order.stateRaw) == 0 {
		return nil, errors.New("offline PoP order lacks v3 state")
	}
	h := sha256.New()
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return nil, err
	}
	for _, record := range []struct {
		table []byte
		key   string
	}{
		{orderCoreV3Table, orderID},
		{orderStateV3Table, orderID},
		{accountOrderPageV3Table, string(indexKey)},
	} {
		if _, _, err := db.hashOfflineRecord(h, record.table,
			record.key); err != nil {
			return nil, err
		}
	}
	var state orderStateV3
	if err := canonicalOrderJSON(order.stateRaw, &state,
		maxOrderV3StateBytes); err != nil {
		return nil, err
	}
	for _, detail := range []struct {
		table  []byte
		digest *[sha256.Size]byte
	}{
		{orderLifecycleV3Table, state.LifecycleHash},
		{orderProblemV3Table, state.ProblemHash},
	} {
		if detail.digest == nil {
			continue
		}
		key, err := orderV3DetailKey(orderID, *detail.digest)
		if err != nil {
			return nil, err
		}
		if _, _, err := db.hashOfflineRecord(h, detail.table,
			string(key)); err != nil {
			return nil, err
		}
	}
	for _, record := range []struct {
		table []byte
		key   string
	}{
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
		authorization, err := db.getPoPDBAuthz(ctx, id)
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
	// Resolved incidents leave the live capacity index but their immutable
	// receipt remains observable without scheduling another repair.
	receipt, archived, err := db.hashOfflineRecord(h, popTraceDERTable, "resolved/"+orderID)
	if err != nil {
		return nil, err
	}
	if archived {
		if traceErr == nil || order.Status != acme.StatusInvalid || order.CertificateID != "" {
			return nil, errors.New("offline PoP archive conflicts with live state")
		}
		trace, traceErr = decodePoPTrace(orderID, receipt)
		if traceErr != nil || trace.Phase != popTraceIncident || trace.Serial == "" {
			return nil, errors.New("offline PoP incident receipt is invalid")
		}
	}
	if traceErr == nil {
		if !trace.matchesOrder(order) || trace.AccountID != order.AccountID ||
			trace.ProvisionerID != order.ProvisionerID ||
			!archived && trace.Slot >= db.popCapacity {
			return nil, errors.New("offline PoP trace ownership is inconsistent")
		}
		serial, exists, err := db.hashOfflineRecord(h, popTraceDERTable, string(trace.serialKey()))
		if err != nil {
			return nil, err
		}
		expected, err := trace.serialBinding()
		if err != nil || !exists || !bytes.Equal(serial, expected) {
			return nil, errors.New("offline PoP serial reservation changed")
		}
		result.Phase = string(trace.Phase)
		result.Serial = trace.Decision.Serial
		result.DERHash = trace.DERHash
		if !archived {
			if _, _, err := db.hashOfflineRecord(h, popActiveTable, string(popSlotKey(trace.Slot))); err != nil {
				return nil, err
			}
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
			var published dbCert
			if err := json.Unmarshal(serialRecord, &serial); err != nil ||
				serial.Serial != trace.Serial ||
				serial.CertificateID != certificateID ||
				json.Unmarshal(directRecord, &published) != nil ||
				published.ID != certificateID ||
				published.CreatedAt.IsZero() {
				return nil, errors.New("offline PoP serial index is inconsistent")
			}
			certificate, err := db.getPoPCertificate(ctx, serial.CertificateID)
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
	if archived {
		if !result.AuthorityStored || result.ACMEPublished {
			return nil, errors.New("offline PoP incident receipt has no matching authority-only result")
		}
		result.Phase = "resolved-v3"
	} else if trace != nil {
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
			if order.Status == acme.StatusInvalid && order.CertificateID == "" &&
				trace.Engaged && trace.Serial != "" && !result.ACMEPublished &&
				(account.Status == acme.StatusDeactivated ||
					account.Status == acme.StatusValid &&
						accountMatchesPoPProvisioner(account,
							order.ProvisionerID, order.PoP)) &&
				result.AuthorityStored {
				result.Action = "resolve-incident"
			}
		}
	}
	copy(result.StateHash[:], h.Sum(nil))
	return result, nil
}

func (db *DB) hashOfflineRecord(h hash.Hash, table []byte,
	key string,
) ([]byte, bool, error) {
	limit, err := db.poPRecordValueLimit(table)
	if err != nil {
		return nil, false, err
	}
	value, err := db.getPoPBounded(table, []byte(key), limit)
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

func (db *DB) poPRecordValueLimit(table []byte) (int, error) {
	switch {
	case bytes.Equal(table, orderCoreV3Table):
		return maxOrderV3CoreBytes, nil
	case bytes.Equal(table, orderStateV3Table):
		return maxOrderV3StateBytes, nil
	case bytes.Equal(table, accountOrderPageV3Table):
		return maxOrderV3IndexBytes, nil
	case bytes.Equal(table, orderLifecycleV3Table),
		bytes.Equal(table, orderProblemV3Table):
		return maxOrderV3DetailBytes, nil
	case bytes.Equal(table, accountTable):
		return maxClassicSQLAccountRecordBytes, nil
	case bytes.Equal(table, authzTable):
		return maxClassicSQLAuthorizationRecordBytes, nil
	case bytes.Equal(table, certTable):
		return maxClassicSQLCertificateRecordBytes, nil
	case bytes.Equal(table, challengeTable):
		return database.MaxBoundedGetValueBytes, nil
	case bytes.Equal(table, popMetadataTable):
		return popCapacityIndexByteLimit(config.MaxPoPActiveOrders), nil
	case bytes.Equal(table, popTraceTable):
		return maxPoPTraceBytes, nil
	case bytes.Equal(table, popTraceDERTable):
		return 2 * composite.MaxTransportChainDERBytes, nil
	case bytes.Equal(table, popActiveTable):
		return 512, nil
	case bytes.Equal(table, popAccountActiveTable):
		capacity := db.popAccountCapacity
		if capacity <= 0 {
			capacity = config.MaxPoPAccountOrders
		}
		if capacity > config.MaxPoPActiveOrders {
			return 0, errors.New("PoP account capacity is out of range")
		}
		return capacity * (2*idLen + 80), nil
	case bytes.Equal(table, certBySerialTable):
		return 512, nil
	case bytes.Equal(table, popAuthzNameIndexTable),
		bytes.Equal(table, orderReplacementTable):
		return 128, nil
	default:
		return 0, errors.New("offline PoP record bucket is not recognized")
	}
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
