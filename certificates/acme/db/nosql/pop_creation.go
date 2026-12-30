// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// popActiveRef is deliberately small. Its slot key is a decimal integer, so
// upkeep can inspect a bounded range with Get rather than listing a table.
type popActiveRef struct {
	Version     int       `json:"version"`
	OrderID     string    `json:"orderID"`
	ChallengeID string    `json:"challengeID"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func popSlotKey(slot int) []byte {
	return []byte(strconv.Itoa(slot))
}

// PoPReady reports local admission state without modifying the store.
func (db *DB) PoPReady() bool {
	db.popMu.Lock()
	defer db.popMu.Unlock()
	return db.popSupported && db.popReady && !db.popPoisoned && db.popCapacity > 0
}

// ConfigurePoP selects operator-provided bounds before PoP is served. A
// reduction cannot hide active slots created under a previous configuration.
// This method does not begin serving PoP; callers must reconcile first.
func (db *DB) ConfigurePoP(capacity, perAccount, orderBytes int) error {
	if db == nil {
		return errors.New("ACME PoP store is absent")
	}
	for attempt := 0; attempt <= db.popSQLConflictRetries; attempt++ {
		err := db.configurePoPOnce(capacity, perAccount, orderBytes)
		if !db.sqlShared || !errors.Is(err, database.ErrCompareFailed) {
			return err
		}
	}
	return errors.New("ACME PoP SQL bootstrap conflict retry budget is exhausted")
}

func (db *DB) configurePoPOnce(capacity, perAccount, orderBytes int) error {
	if db == nil || !db.popSupported || capacity <= 0 ||
		capacity > config.MaxPoPActiveOrders || perAccount <= 0 ||
		perAccount > capacity || perAccount > config.MaxPoPAccountOrders ||
		orderBytes <= 0 ||
		perAccount > config.PoPOrderWriteBudgetBytes/orderBytes ||
		db.sqlShared && db.popSQLConflictRetries <= 0 {
		return errors.New("invalid ACME PoP capacity or backend")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if db.popPoisoned {
		return errors.New("ACME PoP requires repair after account deactivation")
	}
	if db.sqlShared {
		if _, err := db.getPoPBounded(popMetadataTable,
			[]byte(popSQLPoisonKey), 32); !nosql.IsErrNotFound(err) {
			return errors.New("ACME PoP SQL requires repair after account deactivation")
		}
	}
	const metadataKey = "slotCapacity"
	const perAccountKey = "perAccountCapacity"
	const orderBytesKey = "maxStoredOrderBytes"
	prior := 0
	stored, err := db.getPoPBounded(popMetadataTable, []byte(metadataKey), 32)
	switch {
	case err == nil:
		value, ok := strings.CutPrefix(string(stored), "v2:")
		if !ok {
			return errors.New("ACME PoP capacity metadata has an unsupported format")
		}
		prior, err = strconv.Atoi(value)
		if err != nil || prior <= 0 || prior > config.MaxPoPActiveOrders {
			return errors.New("ACME PoP capacity metadata is corrupt")
		}
	case !nosql.IsErrNotFound(err):
		return err
	default:
		// A missing capacity is safe only when all PoP-exclusive state is
		// empty. The name authorization index is shared with classic ACME
		// authorizations and can predate PoP configuration.
		pager, ok := db.db.(boundedStorePager)
		if !ok {
			return errors.New("ACME PoP bootstrap requires bounded paging")
		}
		for _, table := range [][]byte{
			popActiveTable,
			popAccountActiveTable,
			popMetadataTable,
			popTraceTable,
			popTraceDERTable,
		} {
			entries, listErr := pager.ListPage(table, nil, 1, 2048)
			if listErr != nil || len(entries) != 0 {
				return errors.New("ACME PoP bootstrap found state without capacity metadata")
			}
		}
	}
	if db.sqlShared && prior > 0 {
		for key, expected := range map[string]int{
			perAccountKey: perAccount,
			orderBytesKey: orderBytes,
		} {
			value, err := db.getPoPBounded(popMetadataTable, []byte(key), 32)
			if err != nil || string(value) != strconv.Itoa(expected) {
				return errors.New("ACME PoP SQL instances require identical capacity settings")
			}
		}
		if capacity != prior {
			return errors.New("ACME PoP SQL capacity change requires an offline transition")
		}
	}
	activePerAccount := make(map[string]int)
	activeOrders := make(map[string]bool)
	for slot := 0; slot < prior; slot++ {
		ref, readErr := db.readPoPSlot(slot)
		if nosql.IsErrNotFound(readErr) {
			continue
		}
		if readErr != nil || ref.Version != 1 || ref.OrderID == "" {
			return errors.New("ACME PoP active slot is corrupt")
		}
		if slot >= capacity {
			return errors.New("ACME PoP capacity reduction hides an active slot")
		}
		order, readErr := db.getPoPDBOrder(context.Background(), ref.OrderID)
		if readErr != nil || len(order.coreRaw) == 0 ||
			len(order.coreRaw) > orderBytes {
			return errors.New("ACME PoP active order exceeds configured size")
		}
		if order.PoP == nil || !order.PoP.Valid() {
			return errors.New("ACME PoP active order is corrupt")
		}
		storedAccount, readErr := db.getPoPBounded(accountTable,
			[]byte(order.AccountID), maxClassicSQLAccountRecordBytes)
		var account dbAccount
		if readErr != nil || json.Unmarshal(storedAccount, &account) != nil ||
			account.ID != order.AccountID ||
			account.Status != acme.StatusValid && account.Status != acme.StatusDeactivated {
			return errors.New("ACME PoP active slot references an invalid account")
		}
		activePerAccount[order.AccountID]++
		if activeOrders[ref.OrderID] {
			return errors.New("ACME PoP order has duplicate active slots")
		}
		activeOrders[ref.OrderID] = true
		if activePerAccount[order.AccountID] > perAccount {
			return errors.New("ACME PoP per-account capacity reduction hides active orders")
		}
	}
	incidentCount, incidentByAccount, err := db.countPoPIncidents(activeOrders, capacity)
	if err != nil || len(activeOrders)+incidentCount > capacity {
		return errors.New("ACME PoP incidents exceed configured capacity or are corrupt")
	}
	for accountID, count := range incidentByAccount {
		if activePerAccount[accountID]+count > perAccount {
			return errors.New("ACME PoP incidents exceed per-account capacity")
		}
	}
	rebuilt, err := db.buildPoPCapacityIndex(prior, orderBytes)
	if err != nil && prior > 0 {
		return err
	}
	if prior > 0 {
		storedIndex, err := db.getPoPBounded(popMetadataTable,
			[]byte(popIndexKey), popCapacityIndexByteLimit(prior))
		if err != nil {
			return errors.New("ACME PoP capacity index is missing")
		}
		encoded, err := json.Marshal(rebuilt)
		if err != nil || !bytes.Equal(storedIndex, encoded) {
			return errors.New("ACME PoP capacity index differs from durable state")
		}
	}
	if capacity != prior || prior == 0 {
		index, err := db.buildPoPCapacityIndex(capacity, orderBytes)
		if err != nil {
			return err
		}
		encodedIndex, err := json.Marshal(index)
		if err != nil {
			return err
		}
		generation := uint64(1)
		var oldGeneration []byte
		if prior > 0 {
			generation, err = db.readPoPGeneration()
			if err != nil || generation == math.MaxUint64 {
				return errors.New("ACME PoP generation is corrupt or exhausted")
			}
			generation++
			oldGeneration = []byte(strconv.FormatUint(generation-1, 10))
		}
		tx := new(database.Tx)
		if db.sqlShared {
			tx.Cmp(popMetadataTable, []byte(metadataKey), stored)
			tx.Cmp(popMetadataTable, []byte("generation"), oldGeneration)
			if prior > 0 {
				priorIndex, err := db.getPoPBounded(popMetadataTable,
					[]byte(popIndexKey), popCapacityIndexByteLimit(prior))
				if err != nil {
					return err
				}
				tx.Cmp(popMetadataTable, []byte(popIndexKey), priorIndex)
			} else {
				tx.Cmp(popMetadataTable, []byte(popIndexKey), nil)
				tx.Cmp(popMetadataTable, []byte(perAccountKey), nil)
				tx.Cmp(popMetadataTable, []byte(orderBytesKey), nil)
			}
		}
		tx.Set(popMetadataTable, []byte(metadataKey),
			[]byte("v2:"+strconv.Itoa(capacity)))
		tx.Set(popMetadataTable, []byte("generation"),
			[]byte(strconv.FormatUint(generation, 10)))
		tx.Set(popMetadataTable, []byte(popIndexKey), encodedIndex)
		if db.sqlShared {
			tx.Set(popMetadataTable, []byte(perAccountKey),
				[]byte(strconv.Itoa(perAccount)))
			tx.Set(popMetadataTable, []byte(orderBytesKey),
				[]byte(strconv.Itoa(orderBytes)))
		}
		if err := db.db.Update(tx); err != nil {
			return err
		}
	} else if _, err := db.readPoPGeneration(); err != nil {
		return errors.New("ACME PoP generation is corrupt")
	}
	for slot := range db.popRecoveryNotices {
		if slot >= capacity {
			delete(db.popRecoveryNotices, slot)
		}
	}
	db.popCapacity = capacity
	db.popAccountCapacity = perAccount
	db.popOrderBytes = orderBytes
	db.popReady = false
	db.popStarted = false
	return nil
}

// SetPoPSQLConflictRetries selects the number of full-intent retries after a
// confirmed SQL comparison rollback. It has no effect on local backends.
// Reapplying the same budget is safe when startup retries on one DB handle.
func (db *DB) SetPoPSQLConflictRetries(retries int) error {
	if db == nil || retries < 0 ||
		retries > config.MaxPoPSQLConflictRetries ||
		db.sqlShared && retries == 0 {
		return errors.New("invalid ACME PoP SQL conflict retry budget")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if db.popStarted || db.popReady {
		if db.popSQLConflictRetries != retries {
			return errors.New("ACME PoP retry budget cannot change while active")
		}
		return nil
	}
	db.popSQLConflictRetries = retries
	return nil
}

// CreatePoPOrder persists a complete newOrder state vector in one backend
// transaction. It refuses an unconfigured backend and never uses the legacy
// sequence of independent CreateChallenge/CreateAuthorization/CreateOrder calls.
func (db *DB) CreatePoPOrder(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization, verifier [sha256.Size]byte,
) error {
	return db.createPoPOrderWithReplacement(ctx, order, authorizations,
		verifier, "")
}

// CreatePoPOrderReplacing adds the predecessor reservation to the same
// transaction as the PoP capacity, verifier and newOrder resources.
func (db *DB) CreatePoPOrderReplacing(ctx context.Context,
	order *acme.Order, authorizations []*acme.Authorization,
	verifier [sha256.Size]byte, replacesID string,
) error {
	if replacesID == "" || len(replacesID) > 512 {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid predecessor certificate identifier")
	}
	return db.createPoPOrderWithReplacement(ctx, order, authorizations,
		verifier, replacesID)
}

func (db *DB) createPoPOrderWithReplacement(ctx context.Context,
	order *acme.Order, authorizations []*acme.Authorization,
	verifier [sha256.Size]byte, replacesID string,
) error {
	if ctx == nil {
		return errors.New("ACME PoP creation context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if db == nil {
		return errors.New("ACME PoP store is absent")
	}
	var lastRetryable error
	for attempt := 0; attempt <= db.popSQLConflictRetries; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if replacesID != "" {
			if err := db.replacementOccupied(ctx, replacesID); err != nil {
				return err
			}
		}
		err := db.createPoPOrderOnce(ctx, order, authorizations,
			verifier, replacesID)
		if err != nil && ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if replacesID != "" && errors.Is(err, database.ErrCompareFailed) {
			if occupied := db.replacementOccupied(ctx, replacesID); occupied != nil {
				return occupied
			}
		}
		if !db.sqlShared ||
			(!errors.Is(err, database.ErrCompareFailed) &&
				!errors.Is(err, database.ErrTimeConditionFailed)) {
			return err
		}
		lastRetryable = err
		// Both conditions are rejected before COMMIT. No generated ID was
		// published, so a fresh attempt may allocate its own complete set.
		resetPoPIDs(order, authorizations)
	}
	return fmt.Errorf("ACME PoP SQL retry budget is exhausted: %w",
		lastRetryable)
}

func (db *DB) createPoPOrderOnce(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization, verifier [sha256.Size]byte,
	replacesID string,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if ctx == nil || order == nil || !order.PoP.Valid() ||
		order.ID != "" || order.AccountID == "" || order.ProvisionerID == "" ||
		order.Replaces != replacesID ||
		order.Status != acme.StatusPending ||
		verifier == [sha256.Size]byte{} || len(authorizations) == 0 ||
		len(authorizations) != len(order.Identifiers) ||
		len(order.Identifiers) > acme.MaxPoPIdentifiers {
		return acme.NewError(acme.ErrorMalformedType, "invalid PoP order")
	}
	createdAt, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	if !createdAt.Before(order.ExpiresAt) {
		return acme.NewError(acme.ErrorMalformedType, "invalid PoP order")
	}
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return err
	}
	db.popMu.Lock()
	orderBytes := db.popOrderBytes
	db.popMu.Unlock()
	if orderBytes <= 0 {
		return acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP storage is unavailable")
	}
	placeholderID := strings.Repeat("0", idLen)
	projected := dbOrder{
		ID: placeholderID, AccountID: order.AccountID,
		ProvisionerID: order.ProvisionerID, Identifiers: order.Identifiers,
		AuthorizationIDs: make([]string, len(authorizations)),
		Status:           order.Status, NotBefore: order.NotBefore,
		NotAfter: order.NotAfter, CreatedAt: createdAt,
		ExpiresAt: order.ExpiresAt, PoP: order.PoP, Assignment: order.Assignment,
		InitialPolicyJSON:  order.InitialPolicyJSON,
		ReplacementOverlap: order.ReplacementOverlap,
		Replaces:           replacesID,
	}
	for index := range projected.AuthorizationIDs {
		projected.AuthorizationIDs[index] = placeholderID
	}
	popAuthorizations := 0
	var popChallenge *acme.Challenge
	for index, authorization := range authorizations {
		if authorization == nil || authorization.ID != "" ||
			authorization.AccountID != order.AccountID ||
			!matchesPoPOrderIdentifier(order.Identifiers[index], authorization) ||
			!authorization.ExpiresAt.Equal(order.ExpiresAt) ||
			authorization.Status != acme.StatusPending ||
			len(authorization.Challenges) == 0 ||
			len(authorization.Challenges) > acme.MaxPoPIdentifiers {
			return acme.NewError(acme.ErrorMalformedType, "invalid PoP authorization")
		}
		if authorization.Identifier.Type == acme.PoP {
			if popAuthorizations != 0 || authorization.Identifier.Value != "" ||
				len(authorization.Challenges) != 1 ||
				authorization.Challenges[0] == nil ||
				authorization.Challenges[0].Type != acme.POP01 {
				return acme.NewError(acme.ErrorMalformedType, "invalid PoP challenge")
			}
			popAuthorizations++
			popChallenge = authorization.Challenges[0]
		}
		for _, challenge := range authorization.Challenges {
			if challenge == nil || challenge.ID != "" ||
				challenge.AccountID != order.AccountID ||
				challenge.Status != acme.StatusPending ||
				(challenge.Type == acme.POP01) !=
					(authorization.Identifier.Type == acme.PoP) {
				return acme.NewError(acme.ErrorMalformedType, "invalid PoP order challenge")
			}
		}
	}
	if popChallenge == nil || popChallenge.Key !=
		base64.RawURLEncoding.EncodeToString(order.PoP.SubjectSPKI) ||
		len(popChallenge.ChallengeCiphertext) != base64.RawURLEncoding.EncodedLen(order.PoP.Profile.CiphertextSize()) {
		return acme.NewError(acme.ErrorMalformedType, "PoP challenge key or ciphertext size is invalid")
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(popChallenge.ChallengeCiphertext)
	if err != nil || len(ciphertext) != order.PoP.Profile.CiphertextSize() {
		return acme.NewError(acme.ErrorMalformedType, "PoP challenge key or ciphertext is invalid")
	}

	// Account mutations take accountMu before PoP allocation.
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if !db.popSupported || !db.popReady || db.popCapacity <= 0 ||
		db.popAccountCapacity <= 0 || db.popOrderBytes <= 0 {
		return acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP storage is unavailable")
	}
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	account, accountRaw, err := db.readPoPAccountForMutation(ctx,
		order.AccountID)
	if err != nil {
		return fmt.Errorf("read PoP creation account: %w", err)
	}
	if !poPAccountMaySign(account, order.ProvisionerID, order.PoP) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive or belongs to another provisioner")
	}
	index, err := db.readPoPCapacityIndexContext(ctx)
	if err != nil {
		if ctx.Err() == nil {
			db.popReady = false
		}
		return fmt.Errorf("ACME PoP capacity index is unavailable: %w", err)
	}
	available := index.firstFree()
	accountSlots, err := db.readPoPAccountSlotsContext(ctx, order.AccountID,
		db.popCapacity)
	if err != nil {
		return fmt.Errorf("ACME PoP account index is inconsistent: %w", err)
	}
	for _, accountSlot := range accountSlots {
		member, ok := index.Members[accountSlot.OrderID]
		if !ok || !member.Active || member.Slot != accountSlot.Slot ||
			member.AccountID != order.AccountID {
			return acme.NewErrorISE("ACME PoP account index differs from capacity index")
		}
	}
	if available < 0 || len(index.Members) >= db.popCapacity ||
		index.AccountCounts[order.AccountID] >= db.popAccountCapacity {
		return acme.NewErrorISE("ACME PoP active order capacity is exhausted")
	}
	if _, err := db.readPoPSlotContext(ctx, available); !nosql.IsErrNotFound(err) {
		if err != nil {
			if ctx.Err() == nil {
				db.popReady = false
			}
			return fmt.Errorf("read ACME PoP free slot: %w", err)
		}
		db.popReady = false
		return acme.NewErrorISE("ACME PoP free slot is not empty")
	}
	if err := assignPoPIDs(order, authorizations); err != nil {
		return err
	}
	if err := db.ensurePoPIDsFree(ctx, order, authorizations); err != nil {
		return err
	}
	tx := new(database.Tx)
	if replacesID != "" {
		tx.Cmp(orderReplacementTable, []byte(replacesID), nil)
	}
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(order.AccountID), accountRaw)
	}
	order.AuthorizationIDs = make([]string, len(authorizations))
	for i, authorization := range authorizations {
		order.AuthorizationIDs[i] = authorization.ID
		challengeIDs := make([]string, len(authorization.Challenges))
		for j, challenge := range authorization.Challenges {
			challengeIDs[j] = challenge.ID
			record := dbChallenge{
				ID: challenge.ID, AccountID: challenge.AccountID,
				Type: challenge.Type, Status: challenge.Status,
				Token: challenge.Token, Value: challenge.Value,
				Target: challenge.Target, CreatedAt: createdAt,
				PoPOrderID: order.ID, PoPAuthzID: authorization.ID,
			}
			if challenge == popChallenge {
				record.PoPSlot = available
				record.PoPVerifier = verifier[:]
				record.PoPKey = challenge.Key
				record.PoPCiphertext = challenge.ChallengeCiphertext
			}
			encoded, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if db.sqlShared {
				tx.Cmp(challengeTable, []byte(challenge.ID), nil)
			}
			tx.Set(challengeTable, []byte(challenge.ID), encoded)
		}
		record := dbAuthz{
			ID: authorization.ID, AccountID: authorization.AccountID,
			Identifier: authorization.Identifier, Status: authorization.Status,
			Wildcard: authorization.Wildcard,
			Token:    authorization.Token, ChallengeIDs: challengeIDs,
			CreatedAt: createdAt, ExpiresAt: authorization.ExpiresAt,
			PoPOrderID: order.ID,
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if db.sqlShared {
			tx.Cmp(authzTable, []byte(authorization.ID), nil)
		}
		tx.Set(authzTable, []byte(authorization.ID), encoded)
	}
	record := projected
	record.ID = order.ID
	record.AuthorizationIDs = order.AuthorizationIDs
	records, err := encodeOrderV3(&record, 1, nil, nil)
	if err != nil || len(records.core) > db.popOrderBytes {
		return acme.NewError(acme.ErrorMalformedType,
			"PoP order exceeds configured stored size")
	}
	if err := db.createOrderV3Tx(ctx, tx, &record); err != nil {
		return err
	}
	if replacesID != "" {
		tx.Set(orderReplacementTable, []byte(replacesID),
			[]byte(order.ID))
	}
	ref := popActiveRef{
		Version: 1, OrderID: order.ID,
		ChallengeID: popChallenge.ID, ExpiresAt: order.ExpiresAt,
	}
	encoded, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	if db.sqlShared {
		tx.Cmp(popActiveTable, popSlotKey(available), nil)
	}
	tx.Set(popActiveTable, popSlotKey(available), encoded)
	accountSlots = append(accountSlots, popAccountRef{
		Slot: available, OrderID: order.ID,
		ChallengeID: popChallenge.ID,
	})
	slices.SortFunc(accountSlots, func(a, b popAccountRef) int {
		return a.Slot - b.Slot
	})
	encoded, err = json.Marshal(accountSlots)
	if err != nil {
		return err
	}
	tx.Set(popAccountActiveTable, []byte(order.AccountID), encoded)
	if db.sqlShared {
		tx.AssertBeforeServerTime(order.ExpiresAt)
	}
	if db.sqlShared {
		// Capacity comparisons added after createOrderV3Tx must lock before
		// the quota window is asserted and before any data write.
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return err
		}
	}
	if err := db.updatePoPAtomicContext(ctx, tx); err != nil {
		return err
	}
	return nil
}

func resetPoPIDs(order *acme.Order, authorizations []*acme.Authorization) {
	if order != nil {
		order.ID = ""
		order.AuthorizationIDs = nil
	}
	for _, authorization := range authorizations {
		if authorization == nil {
			continue
		}
		authorization.ID = ""
		for _, challenge := range authorization.Challenges {
			if challenge != nil {
				challenge.ID = ""
				challenge.AuthorizationID = ""
			}
		}
	}
}

func (db *DB) readPoPSlot(slot int) (popActiveRef, error) {
	return db.readPoPSlotContext(context.Background(), slot)
}

func (db *DB) readPoPSlotContext(ctx context.Context, slot int) (popActiveRef, error) {
	encoded, err := db.getBoundedContext(ctx, popActiveTable, popSlotKey(slot), 512)
	if err != nil {
		return popActiveRef{}, err
	}
	if len(encoded) > 512 {
		return popActiveRef{}, errors.New("ACME PoP active slot exceeds metadata bound")
	}
	var ref popActiveRef
	if err := json.Unmarshal(encoded, &ref); err != nil {
		return popActiveRef{}, fmt.Errorf("ACME PoP active slot is corrupt: %w", err)
	}
	return ref, nil
}

func assignPoPIDs(order *acme.Order, authorizations []*acme.Authorization) error {
	var err error
	if order.ID, err = randID(); err != nil {
		return err
	}
	for _, authorization := range authorizations {
		if authorization.ID, err = randID(); err != nil {
			return err
		}
		for _, challenge := range authorization.Challenges {
			if challenge.ID, err = randID(); err != nil {
				return err
			}
			challenge.AuthorizationID = authorization.ID
		}
	}
	return nil
}

func matchesPoPOrderIdentifier(identifier acme.Identifier,
	authorization *acme.Authorization,
) bool {
	if authorization == nil || authorization.Identifier.Type != identifier.Type {
		return false
	}
	if identifier.Type == acme.DNS {
		name, wildcard := strings.CutPrefix(identifier.Value, "*.")
		return authorization.Identifier.Value == name &&
			authorization.Wildcard == wildcard
	}
	return authorization.Identifier == identifier && !authorization.Wildcard
}

func (db *DB) ensurePoPIDsFree(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization,
) error {
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return err
	}
	objects := []struct {
		table []byte
		id    string
	}{{orderCoreV3Table, order.ID}}
	for _, authorization := range authorizations {
		objects = append(objects, struct {
			table []byte
			id    string
		}{authzTable, authorization.ID})
		for _, challenge := range authorization.Challenges {
			objects = append(objects, struct {
				table []byte
				id    string
			}{challengeTable, challenge.ID})
		}
	}
	for _, object := range objects {
		_, err := db.getBoundedContext(ctx, object.table, []byte(object.id), 1)
		if err == nil {
			return errors.New("ACME PoP resource ID collision")
		}
		if !nosql.IsErrNotFound(err) {
			return err
		}
	}
	return nil
}
