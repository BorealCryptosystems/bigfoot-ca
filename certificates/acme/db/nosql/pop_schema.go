// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/smallstep/nosql/database"
)

type initialPoPRow struct {
	key   string
	value []byte
}

func initialPoPMetadata(cfg *config.ACMEPoPConfig, sql bool) ([]initialPoPRow, error) {
	if cfg == nil || cfg.Validate() != nil {
		return nil, errors.New("invalid initial PoP configuration")
	}
	index, err := json.Marshal(newPoPCapacityIndex(cfg.MaxActiveOrders))
	if err != nil {
		return nil, err
	}
	rows := []initialPoPRow{
		{"slotCapacity", []byte("v2:" + strconv.Itoa(cfg.MaxActiveOrders))},
		{"generation", []byte("1")},
		{popIndexKey, index},
	}
	if sql {
		rows = append(rows, initialPoPRow{"perAccountCapacity", []byte(strconv.Itoa(cfg.MaxActivePerAccount))}, initialPoPRow{"maxStoredOrderBytes", []byte(strconv.Itoa(cfg.MaxStoredOrderBytes))})
	}
	return rows, nil
}

// AppendInitialPoPMetadata binds an empty capacity index to the same atomic
// publication as the authority identity and order schema.
func AppendInitialPoPMetadata(tx *database.Tx, cfg *config.ACMEPoPConfig, sql bool) error {
	if tx == nil {
		return errors.New("absent PoP publication transaction")
	}
	rows, err := initialPoPMetadata(cfg, sql)
	if err != nil {
		return err
	}
	for _, row := range rows {
		tx.Cmp(popMetadataTable, []byte(row.key), nil)
		tx.Set(popMetadataTable, []byte(row.key), row.value)
	}
	return nil
}

// VerifyInitialSQLPoP checks the rows while the initializer still holds
// exclusive access to the fresh SQL authority.
func VerifyInitialSQLPoP(ctx context.Context, reader interface {
	GetBounded(context.Context, []byte, []byte, int) ([]byte, error)
}, cfg *config.ACMEPoPConfig) error {
	rows, err := initialPoPMetadata(cfg, true)
	if err != nil {
		return err
	}
	for _, row := range rows {
		got, err := reader.GetBounded(ctx, popMetadataTable, []byte(row.key), len(row.value))
		if err != nil || !bytes.Equal(row.value, got) {
			return errors.New("initial SQL PoP metadata is inconsistent")
		}
	}
	return nil
}

// CheckPoPMetadata refuses loss of the initial capacity before startup or
// offline repair. ConfigurePoP separately reconciles the full active index.
func CheckPoPMetadata(reader interface {
	GetBounded([]byte, []byte, int) ([]byte, error)
}) error {
	wire, err := reader.GetBounded(popMetadataTable, []byte("slotCapacity"), 32)
	value, ok := strings.CutPrefix(string(wire), "v2:")
	n, parseErr := strconv.Atoi(value)
	if err != nil || !ok || parseErr != nil || n <= 0 || n > config.MaxPoPActiveOrders || strconv.Itoa(n) != value {
		return errors.New("missing or corrupt KEM store capacity")
	}
	gen, err := reader.GetBounded(popMetadataTable, []byte("generation"), 32)
	generation, parseErr := strconv.ParseUint(string(gen), 10, 64)
	if err != nil || parseErr != nil || generation == 0 || strconv.FormatUint(generation, 10) != string(gen) {
		return errors.New("missing or corrupt KEM generation")
	}
	raw, err := reader.GetBounded(popMetadataTable, []byte(popIndexKey), popCapacityIndexByteLimit(n))
	if err != nil || len(raw) == 0 {
		return errors.New("missing KEM capacity index")
	}
	return nil
}
