// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// PoPStatus exposes counters only. An incident can still hold an active slot,
// so Used counts distinct charged orders, not the sum of the other counters.
type PoPStatus struct {
	Capacity            int             `json:"capacity"`
	PerAccount          int             `json:"perAccount"`
	MaxStoredOrderBytes int             `json:"maxStoredOrderBytes"`
	Used                int             `json:"used"`
	Active              int             `json:"active"`
	Reserved            int             `json:"reserved"`
	Engaged             int             `json:"engaged"`
	Signed              int             `json:"signed"`
	Stored              int             `json:"stored"`
	RetainedIncidents   int             `json:"retainedIncidents"`
	SQLQuarantined      bool            `json:"sqlQuarantined"`
	Order               *PoPOrderStatus `json:"order,omitempty"`
}

// PoPOrderStatus describes a single protected reference. A missing phase
// means there is no live trace or archived incident, not that signing failed.
type PoPOrderStatus struct {
	Status        acme.Status `json:"status"`
	AccountStatus acme.Status `json:"accountStatus"`
	AccountUsed   int         `json:"accountUsed"`
	Phase         string      `json:"phase,omitempty"`
}

// InspectPoPOffline is for a fresh, exclusively owned maintenance adapter.
// It must not use ConfigurePoP, which can reconcile durable state.
func (db *DB) InspectPoPOffline(ctx context.Context, limits *config.ACMEPoPConfig,
	provisionerName, orderID string,
) (*PoPStatus, error) {
	if db == nil || !db.offlineOrderMaintenance || ctx == nil || ctx.Err() != nil ||
		limits == nil || limits.Validate() != nil || (orderID == "") != (provisionerName == "") {
		return nil, errors.New("invalid offline PoP inspection")
	}
	authority, ok := db.db.(*authoritydb.DB)
	if !ok || authority == nil || CheckPoPMetadata(authority) != nil {
		return nil, errors.New("invalid offline PoP metadata")
	}
	rows, err := initialPoPMetadata(limits, db.sqlShared)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.key == popIndexKey || row.key == "generation" {
			continue
		}
		value, err := authority.GetBounded(popMetadataTable, []byte(row.key), 32)
		if err != nil || !bytes.Equal(value, row.value) {
			return nil, errors.New("PoP capacity differs from configuration")
		}
	}
	db.popCapacity = limits.MaxActiveOrders
	db.popAccountCapacity = limits.MaxActivePerAccount
	db.popOrderBytes = limits.MaxStoredOrderBytes
	stored, err := db.readPoPCapacityIndex()
	if err != nil {
		return nil, err
	}
	status := &PoPStatus{
		Capacity:            db.popCapacity,
		PerAccount:          db.popAccountCapacity,
		MaxStoredOrderBytes: db.popOrderBytes,
		Used:                len(stored.Members),
	}
	status.SQLQuarantined, err = db.poPTracePreservationQuarantined()
	if err != nil {
		return nil, err
	}
	rebuilt, err := db.inspectPoPCapacity(ctx, db.popCapacity, db.popOrderBytes, func(phase popTracePhase) {
		switch phase {
		case popTraceReserved:
			status.Reserved++
		case popTraceEngaged:
			status.Engaged++
		case popTraceSigned:
			status.Signed++
		case popTraceStored:
			status.Stored++
		case popTraceIncident:
			status.RetainedIncidents++
		}
	})
	// readPoPCapacityIndex already verifies both counters and bitmap against
	// the members. Reconstruct those members independently from durable rows.
	if err != nil || !maps.Equal(rebuilt.Members, stored.Members) {
		return nil, errors.New("PoP index differs from slots or traces")
	}
	for _, member := range stored.Members {
		if member.Active {
			status.Active++
		}
	}
	if orderID != "" {
		order, err := db.getPoPDBOrder(ctx, orderID)
		if err != nil || order.PoP == nil || order.PoP.ProvisionerName != provisionerName {
			return nil, errors.New("PoP reference is not in scope")
		}
		account, err := db.getPoPDBAccount(ctx, order.AccountID)
		if err != nil || !accountMatchesPoPProvisioner(account, order.ProvisionerID, order.PoP) {
			return nil, errors.New("PoP owner is not in scope")
		}
		diagnosis, err := db.DiagnoseOfflinePoP(ctx, authority, orderID, time.Now())
		if err != nil {
			return nil, err
		}
		switch diagnosis.OrderStatus {
		case acme.StatusPending, acme.StatusReady, acme.StatusProcessing, acme.StatusValid, acme.StatusInvalid:
		default:
			return nil, errors.New("invalid PoP order status")
		}
		if diagnosis.AccountStatus != acme.StatusValid && diagnosis.AccountStatus != acme.StatusDeactivated && diagnosis.AccountStatus != acme.StatusRevoked {
			return nil, errors.New("invalid PoP account status")
		}
		status.Order = &PoPOrderStatus{
			Status:        diagnosis.OrderStatus,
			AccountStatus: diagnosis.AccountStatus,
			Phase:         diagnosis.Phase,
			AccountUsed:   stored.AccountCounts[order.AccountID],
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return status, nil
}
