// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// MySQL's existing BLOB value column holds at most 65,535 bytes. Check the
// encoded index before a transaction so PostgreSQL and MySQL have the same
// documented limit even when a deployment uses MEDIUMBLOB.
const maxEABProvisionerIndexBytes = 65535
const maxEABReferenceIndexBytes = 1024
const maxEABStoredPageBytes = 2 << 20
const maxEABAdminSQLRetries = 16

// readEABReferenceIndex verifies both the versioned index and its EAB row.
func (db *DB) readEABReferenceIndex(ctx context.Context,
	provisionerID, reference string,
) ([]byte, []byte, *dbExternalAccountKey, error) {
	if ctx == nil || provisionerID == "" ||
		len(provisionerID) > 255 || reference == "" || len(reference) > 256 {
		return nil, nil, nil, errors.New("invalid EAB reference lookup")
	}
	indexKey := []byte(referenceKey(provisionerID, reference))
	wire, err := db.getBoundedContext(ctx, externalAccountKeyIDsByReferenceTable,
		indexKey, maxEABReferenceIndexBytes)
	if nosql.IsErrNotFound(err) {
		return nil, nil, nil, acme.ErrNotFound
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("error loading ACME EAB key for reference %s: %w", reference, err)
	}
	var indexed dbExternalAccountKeyReference
	if err := json.Unmarshal(wire, &indexed); err != nil {
		return nil, nil, nil, fmt.Errorf("error unmarshaling ACME EAB key for reference %s: %w", reference, err)
	}
	if indexed.Reference != reference || indexed.ExternalAccountKeyID == "" {
		return nil, nil, nil, errors.New("external account key reference differs from its index")
	}
	row, err := db.getDBExternalAccountKey(ctx, indexed.ExternalAccountKeyID)
	if err != nil {
		return nil, nil, nil, err
	}
	if row.ID != indexed.ExternalAccountKeyID || row.Reference != reference ||
		row.ProvisionerID != provisionerID {
		return nil, nil, nil, errors.New("external account key reference differs from its index")
	}
	return indexKey, wire, row, nil
}

func (db *DB) getPagedExternalAccountKeys(ctx context.Context,
	provisionerID, cursor string, limit int,
) ([]*acme.ExternalAccountKey, string, error) {
	if ctx == nil || provisionerID == "" ||
		len(provisionerID) > 255 || len(cursor) > 255 ||
		limit <= 0 || limit > 32 {
		return nil, "", errors.New("invalid EAB list request")
	}
	indexWire, ids, err := db.readEABProvisionerIndex(ctx, provisionerID)
	if err != nil {
		return nil, "", err
	}
	sort.Strings(ids)
	start := sort.SearchStrings(ids, cursor)
	for start < len(ids) && ids[start] <= cursor {
		start++
	}
	end := min(start+limit, len(ids))
	keys := make([]*acme.ExternalAccountKey, 0, end-start)
	usedBytes := len(indexWire)
	for _, id := range ids[start:end] {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		rowWire, err := db.getBoundedContext(ctx, externalAccountKeyTable,
			[]byte(id), maxEABRecordBytes)
		if err != nil {
			return nil, "", fmt.Errorf("read EAB list row: %w", err)
		}
		if len(rowWire) > maxEABStoredPageBytes-usedBytes {
			if len(keys) == 0 {
				return nil, "", errors.New("EAB list row exceeds page budget")
			}
			return keys, ids[start+len(keys)-1], nil
		}
		usedBytes += len(rowWire)
		var row dbExternalAccountKey
		if json.Unmarshal(rowWire, &row) != nil || row.ID != id ||
			row.ProvisionerID != provisionerID {
			return nil, "", errors.New("EAB provisioner index differs from key")
		}
		keys = append(keys, &acme.ExternalAccountKey{
			ID: row.ID, ProvisionerID: row.ProvisionerID,
			Reference: row.Reference, AccountID: row.AccountID,
			HmacKey: row.HmacKey, CreatedAt: row.CreatedAt,
			BoundAt: row.BoundAt, Policy: row.Policy,
		})
	}
	if end < len(ids) {
		return keys, ids[end-1], nil
	}
	return keys, "", nil
}

func (db *DB) readEABProvisionerIndex(ctx context.Context, provisionerID string) (
	[]byte, []string, error,
) {
	wire, err := db.getBoundedContext(ctx, externalAccountKeyIDsByProvisionerIDTable,
		[]byte(provisionerID), maxEABProvisionerIndexBytes)
	if nosql.IsErrNotFound(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read EAB provisioner index: %w", err)
	}
	if len(wire) > maxEABProvisionerIndexBytes {
		return nil, nil, errors.New("EAB provisioner index is too large")
	}
	var ids []string
	if err := json.Unmarshal(wire, &ids); err != nil {
		return nil, nil, errors.New("EAB provisioner index is invalid")
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" || len(id) > 255 {
			return nil, nil, errors.New("EAB provisioner index contains invalid ID")
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, nil, errors.New("EAB provisioner index contains duplicate ID")
		}
		seen[id] = struct{}{}
	}
	return wire, ids, nil
}

func (db *DB) createSQLExternalAccountKey(ctx context.Context,
	key *dbExternalAccountKey,
) error {
	if ctx == nil || key == nil || key.ID == "" ||
		len(key.ID) > 255 || key.ProvisionerID == "" ||
		len(key.ProvisionerID) > 255 ||
		key.Reference != "" &&
			len(referenceKey(key.ProvisionerID, key.Reference)) > 255 {
		return errors.New("invalid EAB creation")
	}
	for attempt := 0; attempt < maxEABAdminSQLRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := db.createSQLExternalAccountKeyOnce(ctx, key)
		if err == nil {
			return nil
		}
		if canceled := ctx.Err(); canceled != nil {
			return errors.Join(err, canceled)
		}
		if !errors.Is(err, database.ErrCompareFailed) {
			return err
		}
		if key.Reference != "" {
			_, _, _, lookupErr := db.readEABReferenceIndex(ctx,
				key.ProvisionerID, key.Reference)
			if lookupErr == nil {
				return acme.ErrEABReferenceExists
			}
			if !acme.IsErrNotFound(lookupErr) {
				return fmt.Errorf("check EAB reference conflict: %w", lookupErr)
			}
		}
		if _, lookupErr := db.getBoundedContext(ctx, externalAccountKeyTable,
			[]byte(key.ID), 1); lookupErr == nil {
			return errors.New("EAB identifier already exists")
		} else if !nosql.IsErrNotFound(lookupErr) {
			return fmt.Errorf("check EAB identifier conflict: %w", lookupErr)
		}
	}
	return errors.New("EAB provisioner index remained contended")
}

func (db *DB) createSQLExternalAccountKeyOnce(ctx context.Context,
	key *dbExternalAccountKey,
) error {
	if key.Reference != "" {
		_, _, _, err := db.readEABReferenceIndex(ctx,
			key.ProvisionerID, key.Reference)
		if err == nil {
			return acme.ErrEABReferenceExists
		}
		if !acme.IsErrNotFound(err) {
			return err
		}
	}
	previous, ids, err := db.readEABProvisionerIndex(ctx, key.ProvisionerID)
	if err != nil {
		return err
	}
	if slices.Contains(ids, key.ID) {
		return errors.New("EAB identifier already indexed")
	}
	ids = append(ids, key.ID)
	indexWire, err := json.Marshal(ids)
	if err != nil || len(indexWire) > maxEABProvisionerIndexBytes {
		return errors.New("EAB provisioner index capacity exceeded")
	}
	keyWire, err := json.Marshal(key)
	if err != nil || len(keyWire) > maxEABRecordBytes {
		return errors.New("EAB record capacity exceeded")
	}
	tx := new(database.Tx)
	tx.Cmp(externalAccountKeyTable, []byte(key.ID), nil)
	tx.Cmp(externalAccountKeyIDsByProvisionerIDTable,
		[]byte(key.ProvisionerID), previous)
	tx.Set(externalAccountKeyTable, []byte(key.ID), keyWire)
	tx.Set(externalAccountKeyIDsByProvisionerIDTable,
		[]byte(key.ProvisionerID), indexWire)
	if key.Reference != "" {
		refKey := []byte(referenceKey(key.ProvisionerID, key.Reference))
		refWire, err := json.Marshal(&dbExternalAccountKeyReference{
			Reference: key.Reference, ExternalAccountKeyID: key.ID,
		})
		if err != nil {
			return err
		}
		if len(refWire) > maxEABReferenceIndexBytes {
			return errors.New("EAB reference index capacity exceeded")
		}
		tx.Cmp(externalAccountKeyIDsByReferenceTable, refKey, nil)
		tx.Set(externalAccountKeyIDsByReferenceTable, refKey, refWire)
	}
	if err := db.updateContext(ctx, tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return err
		}
		return fmt.Errorf("EAB creation outcome is uncertain: %w", err)
	}
	return nil
}

func (db *DB) deleteSQLExternalAccountKey(ctx context.Context,
	key *dbExternalAccountKey,
) error {
	if ctx == nil || key == nil {
		return errors.New("invalid EAB deletion")
	}
	for attempt := 0; attempt < maxEABAdminSQLRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := db.deleteSQLExternalAccountKeyOnce(ctx, key)
		if err == nil {
			return nil
		}
		if canceled := ctx.Err(); canceled != nil {
			return errors.Join(err, canceled)
		}
		if !errors.Is(err, database.ErrCompareFailed) {
			return err
		}
	}
	return errors.New("EAB deletion index remained contended")
}

func (db *DB) deleteSQLExternalAccountKeyOnce(ctx context.Context,
	key *dbExternalAccountKey,
) error {
	keyWire, err := db.getBoundedContext(ctx, externalAccountKeyTable,
		[]byte(key.ID), maxEABRecordBytes)
	if err != nil {
		return fmt.Errorf("read EAB before deletion: %w", err)
	}
	var current dbExternalAccountKey
	if err := json.Unmarshal(keyWire, &current); err != nil ||
		current.ProvisionerID != key.ProvisionerID ||
		current.AccountID != key.AccountID || current.Reference != key.Reference {
		return errors.New("EAB changed before deletion")
	}
	previous, ids, err := db.readEABProvisionerIndex(ctx, key.ProvisionerID)
	if err != nil {
		return err
	}
	if !slices.Contains(ids, key.ID) {
		return errors.New("EAB provisioner index is incomplete")
	}
	ids = removeElement(ids, key.ID)
	indexWire, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(externalAccountKeyTable, []byte(key.ID), keyWire)
	tx.Cmp(externalAccountKeyIDsByProvisionerIDTable,
		[]byte(key.ProvisionerID), previous)
	tx.Del(externalAccountKeyTable, []byte(key.ID))
	tx.Set(externalAccountKeyIDsByProvisionerIDTable,
		[]byte(key.ProvisionerID), indexWire)
	if key.Reference != "" {
		refKey, refWire, row, err := db.readEABReferenceIndex(
			ctx, key.ProvisionerID, key.Reference)
		if err != nil {
			return fmt.Errorf("read EAB reference before deletion: %w", err)
		}
		if row.ID != key.ID {
			return errors.New("EAB reference index differs from key")
		}
		tx.Cmp(externalAccountKeyIDsByReferenceTable, refKey, refWire)
		tx.Del(externalAccountKeyIDsByReferenceTable, refKey)
	}
	if key.AccountID != "" {
		accountKey := []byte(key.AccountID)
		indexedKey, err := db.getBoundedContext(ctx, externalAccountKeyByAccountIDTable,
			accountKey, maxEABIndexIDBytes)
		if err != nil {
			return fmt.Errorf("read EAB account index before deletion: %w", err)
		}
		if !bytes.Equal(indexedKey, []byte(key.ID)) {
			return errors.New("EAB account index is invalid")
		}
		tx.Cmp(externalAccountKeyByAccountIDTable,
			accountKey, indexedKey)
		tx.Del(externalAccountKeyByAccountIDTable, accountKey)
	}
	if err := db.updateContext(ctx, tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return err
		}
		return fmt.Errorf("EAB deletion outcome is uncertain: %w", err)
	}
	return nil
}
