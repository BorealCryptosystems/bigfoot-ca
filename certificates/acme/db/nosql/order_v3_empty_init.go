// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/smallstep/nosql/database"
)

// InitializeEmptyOrdersV3 publishes the authority role, the v3 schema marker
// and the durable quota policy in one transaction. Empty authorization
// indexes need no rows. The caller must
// have established that this is a new, empty authority store while holding
// the local store lock or a separate SQL initialization identity. Any
// populated ACME table or an existing marker is not a fresh store.
func (db *DB) InitializeEmptyOrdersV3(ctx context.Context,
	limits OrderV3Limits, roleTable, roleKey, role []byte,
) error {
	return db.InitializeEmptyAuthorityOrders(ctx, limits, roleTable, roleKey, role, nil)
}

// InitializeEmptyAuthorityOrders includes PoP capacity when enabled.
func (db *DB) InitializeEmptyAuthorityOrders(ctx context.Context, limits OrderV3Limits, roleTable, roleKey, role []byte, pop *config.ACMEPoPConfig) error {
	if !orderV3WritersIntegrated {
		return ErrOrderV3Unavailable
	}
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		len(roleTable) == 0 || len(roleKey) == 0 || len(role) == 0 {
		return errors.New("empty ACME order v3 initialization is invalid")
	}
	tx, policy, err := BuildEmptyOrdersV3Tx(limits,
		roleTable, roleKey, role)
	if err != nil {
		return err
	}
	if pop != nil {
		if err := AppendInitialPoPMetadata(tx, pop, false); err != nil {
			return err
		}
	}
	inspector, ok := db.db.(interface {
		HasAny([]byte) (bool, error)
	})
	if !ok {
		return errors.New("empty ACME order store cannot be inspected")
	}
	for _, table := range TableNames() {
		if err := ctx.Err(); err != nil {
			return err
		}
		occupied, err := inspector.HasAny(table)
		if err != nil || occupied {
			return fmt.Errorf("ACME table %s is occupied or unavailable", table)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := db.db.Update(tx); err != nil {
		if pop != nil {
			return errors.New("initial KEM schema publication not confirmed, inspect before restart")
		}
		storedRole, roleErr := db.boundedValue(roleTable, roleKey, 4096)
		marker, markerErr := db.boundedValue(orderV3MetaTable,
			orderV3CompleteKey, len(orderV3CompleteValue))
		storedPolicy, policyErr := db.boundedValue(orderV3MetaTable,
			orderV3QuotaPolicyKey, maxOrderV3QuotaRecordBytes)
		if roleErr == nil && markerErr == nil &&
			policyErr == nil && bytes.Equal(storedRole, role) &&
			bytes.Equal(marker, orderV3CompleteValue) &&
			bytes.Equal(storedPolicy, policy) {
			return nil
		}
		return errors.New("empty ACME order v3 initialization is uncertain")
	}
	return nil
}

// BuildEmptyOrdersV3Tx prepares the exact v3 publication transaction without
// reading or writing a store. SQL initialization supplies its own pinned
// connection, empty-schema proof and writer exclusion before committing it.
func BuildEmptyOrdersV3Tx(limits OrderV3Limits,
	roleTable, roleKey, role []byte,
) (*database.Tx, []byte, error) {
	if !orderV3WritersIntegrated {
		return nil, nil, ErrOrderV3Unavailable
	}
	if len(roleTable) == 0 || len(roleKey) == 0 || len(role) == 0 {
		return nil, nil, errors.New("empty ACME order v3 role is invalid")
	}
	policy, err := orderV3PolicyWire(limits)
	if err != nil {
		return nil, nil, err
	}
	tx := new(database.Tx)
	tx.Cmp(roleTable, roleKey, nil)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, nil)
	tx.Cmp(orderV3MetaTable, orderV3QuotaPolicyKey, nil)
	tx.Set(roleTable, roleKey, role)
	tx.Set(orderV3MetaTable, orderV3QuotaPolicyKey, policy)
	tx.Set(orderV3MetaTable, orderV3CompleteKey,
		orderV3CompleteValue)
	return tx, policy, nil
}

// VerifyEmptyOrdersV3Publication reads the values that jointly make the
// published empty schema usable. It never infers a successful commit from an
// error returned by Update.
func VerifyEmptyOrdersV3Publication(ctx context.Context,
	reader interface {
		GetBounded(context.Context, []byte, []byte, int) ([]byte, error)
	}, roleTable, roleKey, role, policy []byte,
) error {
	if ctx == nil || ctx.Err() != nil || reader == nil || len(role) == 0 ||
		len(policy) == 0 {
		return errors.New("empty ACME order publication cannot be verified")
	}
	for _, check := range []struct {
		table []byte
		key   []byte
		want  []byte
		limit int
	}{
		{roleTable, roleKey, role, 4096},
		{orderV3MetaTable, orderV3CompleteKey,
			orderV3CompleteValue, len(orderV3CompleteValue)},
		{orderV3MetaTable, orderV3QuotaPolicyKey,
			policy, maxOrderV3QuotaRecordBytes},
	} {
		got, err := reader.GetBounded(ctx, check.table, check.key,
			check.limit)
		if err != nil || !bytes.Equal(got, check.want) {
			return errors.New("empty ACME order publication differs from durable state")
		}
	}
	return nil
}
