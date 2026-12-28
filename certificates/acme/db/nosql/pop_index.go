// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math/bits"
	"slices"
	"strconv"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const popIndexKey = "capacityIndex"

type popIndexMember struct {
	AccountID string `json:"accountID"`
	Slot      int    `json:"slot"`
	Active    bool   `json:"active"`
	Incident  bool   `json:"incident"`
}

// popCapacityIndex is one bounded PoP record. Classic order and account
// writers do not access it. A transaction changes this record with every
// affected slot or incident; startup reconstructs and compares it to storage.
type popCapacityIndex struct {
	Version       int                       `json:"version"`
	Capacity      int                       `json:"capacity"`
	Used          []uint64                  `json:"used"`
	Members       map[string]popIndexMember `json:"members"`
	AccountCounts map[string]int            `json:"accountCounts"`
}

func newPoPCapacityIndex(capacity int) *popCapacityIndex {
	return &popCapacityIndex{
		Version: 2, Capacity: capacity,
		Used:          make([]uint64, (capacity+63)/64),
		Members:       make(map[string]popIndexMember),
		AccountCounts: make(map[string]int),
	}
}

func (index *popCapacityIndex) firstFree() int {
	for word, used := range index.Used {
		free := ^used
		if word == len(index.Used)-1 && index.Capacity%64 != 0 {
			free &= (uint64(1) << uint(index.Capacity%64)) - 1
		}
		if free != 0 {
			return word*64 + bits.TrailingZeros64(free)
		}
	}
	return -1
}

func (index *popCapacityIndex) setSlot(slot int, used bool) error {
	if slot < 0 || slot >= index.Capacity {
		return errors.New("ACME PoP index slot is out of range")
	}
	mask := uint64(1) << uint(slot%64)
	old := index.Used[slot/64]&mask != 0
	if old == used {
		return errors.New("ACME PoP index slot transition is inconsistent")
	}
	if used {
		index.Used[slot/64] |= mask
	} else {
		index.Used[slot/64] &^= mask
	}
	return nil
}

func (index *popCapacityIndex) put(orderID string,
	member popIndexMember,
) error {
	if orderID == "" || member.AccountID == "" ||
		!member.Active && !member.Incident {
		return errors.New("ACME PoP index member is invalid")
	}
	if prior, ok := index.Members[orderID]; ok {
		if prior.Active || prior.Incident {
			return errors.New("ACME PoP index has a duplicate order")
		}
	}
	if member.Active {
		if err := index.setSlot(member.Slot, true); err != nil {
			return err
		}
	}
	index.Members[orderID] = member
	index.AccountCounts[member.AccountID]++
	return nil
}

func popCapacityIndexByteLimit(capacity int) int {
	return capacity*(3*idLen+128) + 1024
}

func (db *DB) buildPoPCapacityIndex(capacity, orderBytes int) (*popCapacityIndex,
	error,
) {
	return db.inspectPoPCapacity(context.Background(), capacity, orderBytes, nil)
}

func (db *DB) inspectPoPCapacity(ctx context.Context, capacity, orderBytes int,
	visit func(popTracePhase),
) (*popCapacityIndex, error) {
	index := newPoPCapacityIndex(capacity)
	for slot := 0; slot < capacity; slot++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ref, err := db.readPoPSlot(slot)
		if nosql.IsErrNotFound(err) {
			continue
		}
		if err != nil || ref.Version != 1 || ref.OrderID == "" {
			return nil, errors.New("ACME PoP index has a corrupt active slot")
		}
		order, err := db.getPoPDBOrder(ctx, ref.OrderID)
		if err != nil || len(order.coreRaw) == 0 ||
			len(order.coreRaw) > orderBytes {
			return nil, errors.New("ACME PoP index has an oversized active order")
		}
		if order.PoP == nil || !order.PoP.Valid() {
			return nil, errors.New("ACME PoP index has a corrupt active order")
		}
		if err := index.put(ref.OrderID, popIndexMember{
			AccountID: order.AccountID, Slot: slot, Active: true,
		}); err != nil {
			return nil, err
		}
	}
	err := db.scanPoPTraces(capacity, func(trace *popTrace) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if visit != nil {
			visit(trace.Phase)
		}
		member, exists := index.Members[trace.OrderID]
		if trace.Phase != popTraceIncident {
			if !exists || member.AccountID != trace.AccountID ||
				member.Slot != trace.Slot {
				return errors.New("ACME PoP trace has no active slot")
			}
			return nil
		}
		if exists {
			if member.AccountID != trace.AccountID {
				return errors.New("ACME PoP incident account mismatch")
			}
			member.Incident = true
			index.Members[trace.OrderID] = member
		} else if err := index.put(trace.OrderID, popIndexMember{
			AccountID: trace.AccountID, Incident: true,
		}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(index.Members) > capacity {
		return nil, errors.New("ACME PoP index exceeds global capacity")
	}
	return index, nil
}

func (db *DB) readPoPCapacityIndex() (*popCapacityIndex, error) {
	return db.readPoPCapacityIndexContext(context.Background())
}

func (db *DB) readPoPCapacityIndexContext(ctx context.Context) (*popCapacityIndex, error) {
	data, err := db.getBoundedContext(ctx, popMetadataTable, []byte(popIndexKey),
		popCapacityIndexByteLimit(db.popCapacity))
	if err != nil {
		return nil, err
	}
	var index popCapacityIndex
	if err := json.Unmarshal(data, &index); err != nil ||
		index.Version != 2 || index.Capacity != db.popCapacity ||
		len(index.Used) != (index.Capacity+63)/64 ||
		index.Members == nil || index.AccountCounts == nil ||
		len(index.Members) > index.Capacity {
		return nil, errors.New("ACME PoP capacity index is corrupt")
	}
	if err := index.validate(); err != nil {
		return nil, err
	}
	return &index, nil
}

func (index *popCapacityIndex) validate() error {
	if index == nil || index.Capacity <= 0 ||
		len(index.Used) != (index.Capacity+63)/64 ||
		len(index.Members) > index.Capacity {
		return errors.New("ACME PoP capacity index shape is invalid")
	}
	rebuilt := newPoPCapacityIndex(index.Capacity)
	for orderID, member := range index.Members {
		if err := rebuilt.put(orderID, member); err != nil {
			return err
		}
	}
	if !slices.Equal(rebuilt.Used, index.Used) ||
		!maps.Equal(rebuilt.AccountCounts, index.AccountCounts) {
		return errors.New("ACME PoP capacity index counters are inconsistent")
	}
	return nil
}

func (db *DB) extendPoPCapacityIndexContext(ctx context.Context, tx *database.Tx) error {
	index, err := db.readPoPCapacityIndexContext(ctx)
	if err != nil {
		return err
	}
	type change struct {
		accountID   string
		activeSet   bool
		active      bool
		slot        int
		incidentSet bool
		incident    bool
		traceSet    bool
	}
	changes := make(map[string]*change)
	for _, entry := range tx.Operations {
		if entry == nil || entry.Cmd == database.CmpOrRollback {
			continue
		}
		switch {
		case bytes.Equal(entry.Bucket, popActiveTable):
			slot, err := strconv.Atoi(string(entry.Key))
			if err != nil || slot < 0 || slot >= index.Capacity {
				return errors.New("ACME PoP slot mutation is invalid")
			}
			var ref popActiveRef
			if entry.Cmd == database.Set {
				if json.Unmarshal(entry.Value, &ref) != nil ||
					ref.OrderID == "" {
					return errors.New("ACME PoP active mutation is corrupt")
				}
			} else {
				ref, err = db.readPoPSlotContext(ctx, slot)
				if err != nil {
					return err
				}
			}
			item := changes[ref.OrderID]
			if item == nil {
				item = &change{}
				changes[ref.OrderID] = item
			}
			item.activeSet = true
			item.active = entry.Cmd == database.Set
			item.slot = slot
		case bytes.Equal(entry.Bucket, popTraceTable):
			orderID := string(entry.Key)
			item := changes[orderID]
			if item == nil {
				item = &change{}
				changes[orderID] = item
			}
			item.incidentSet = true
			if entry.Cmd == database.Set {
				item.traceSet = true
				var trace popTrace
				if json.Unmarshal(entry.Value, &trace) != nil ||
					trace.OrderID != orderID {
					return errors.New("ACME PoP trace mutation is corrupt")
				}
				item.incident = trace.Phase == popTraceIncident
				item.accountID = trace.AccountID
			}
		}
	}
	dirty := false
	for orderID, change := range changes {
		old, exists := index.Members[orderID]
		next := old
		if change.accountID != "" {
			next.AccountID = change.accountID
		}
		if change.activeSet {
			if change.active {
				next.Active = true
				next.Slot = change.slot
			} else {
				if !exists || !old.Active || old.Slot != change.slot {
					return errors.New("ACME PoP index removal does not match slot")
				}
				next.Active = false
				next.Slot = 0
			}
		}
		if change.incidentSet {
			next.Incident = change.incident
		}
		if change.traceSet && !next.Active && !next.Incident {
			return errors.New("ACME PoP trace has no reserved capacity")
		}
		if next.Active && !exists {
			// The order is part of this transaction and is not yet stored.
			for _, entry := range tx.Operations {
				if entry != nil && entry.Cmd == database.Set &&
					string(entry.Key) == orderID &&
					bytes.Equal(entry.Bucket, orderCoreV3Table) {
					var core orderCoreV3
					if canonicalOrderJSON(entry.Value, &core,
						maxOrderV3CoreBytes) == nil && core.ID == orderID {
						next.AccountID = core.AccountID
					}
				}
			}
		}
		if next.Active || next.Incident {
			if next.AccountID == "" {
				return errors.New("ACME PoP index member has no account")
			}
		}
		if !exists || old != next || !next.Active && !next.Incident {
			dirty = true
		}
		if old.Active && (!next.Active || old.Slot != next.Slot) {
			if err := index.setSlot(old.Slot, false); err != nil {
				return err
			}
		}
		if next.Active && (!old.Active || old.Slot != next.Slot) {
			if err := index.setSlot(next.Slot, true); err != nil {
				return err
			}
		}
		if exists && (old.Active || old.Incident) {
			index.AccountCounts[old.AccountID]--
			if index.AccountCounts[old.AccountID] == 0 {
				delete(index.AccountCounts, old.AccountID)
			}
		}
		if next.Active || next.Incident {
			index.Members[orderID] = next
			index.AccountCounts[next.AccountID]++
		} else {
			delete(index.Members, orderID)
		}
	}
	if len(index.Members) > index.Capacity {
		return errors.New("ACME PoP global capacity is exhausted")
	}
	if err := index.validate(); err != nil {
		return err
	}
	for _, count := range index.AccountCounts {
		if count < 0 || count > db.popAccountCapacity {
			return errors.New("ACME PoP per-account capacity is exhausted")
		}
	}
	if !dirty {
		return nil
	}
	encoded, err := json.Marshal(index)
	if err != nil {
		return err
	}
	tx.Set(popMetadataTable, []byte(popIndexKey), encoded)
	return nil
}
