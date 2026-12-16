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
		if _, err := db.db.Get(popMetadataTable,
			[]byte(popSQLPoisonKey)); !nosql.IsErrNotFound(err) {
			return errors.New("ACME PoP SQL requires repair after account deactivation")
		}
	}
	const metadataKey = "slotCapacity"
	const perAccountKey = "perAccountCapacity"
	const orderBytesKey = "maxStoredOrderBytes"
	prior := 0
	versioned := false
	stored, err := db.db.Get(popMetadataTable, []byte(metadataKey))
	switch {
	case err == nil:
		value := string(stored)
		if upgraded, ok := strings.CutPrefix(value, "v2:"); ok {
			value = upgraded
			versioned = true
		}
		prior, err = strconv.Atoi(value)
		if err != nil || prior <= 0 || prior > config.MaxPoPActiveOrders {
			return errors.New("ACME PoP capacity metadata is corrupt")
		}
	case !nosql.IsErrNotFound(err):
		return err
	default:
		// A missing metadata record is safe only if the PoP active namespace
		// is empty. This is an exceptional startup check, not the sweeper.
		entries, listErr := db.db.List(popActiveTable)
		if listErr != nil {
			return listErr
		}
		if len(entries) != 0 {
			return errors.New("ACME PoP bootstrap metadata is absent with existing state")
		}
	}
	if db.sqlShared && prior > 0 && !versioned {
		return errors.New("ACME PoP SQL does not accept legacy capacity metadata")
	}
	if db.sqlShared && prior == 0 {
		entries, err := db.db.List(popTraceTable)
		if err != nil || len(entries) != 0 {
			return errors.New("ACME PoP SQL bootstrap found unowned trace state")
		}
	}
	if db.sqlShared && versioned {
		for key, expected := range map[string]int{
			perAccountKey: perAccount,
			orderBytesKey: orderBytes,
		} {
			value, err := db.db.Get(popMetadataTable, []byte(key))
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
		storedOrder, readErr := db.db.Get(orderTable, []byte(ref.OrderID))
		if readErr != nil || len(storedOrder) > orderBytes {
			return errors.New("ACME PoP active order exceeds configured size")
		}
		order, readErr := db.getDBOrder(context.Background(), ref.OrderID)
		if readErr != nil || order.PoP == nil || !order.PoP.Valid() {
			return errors.New("ACME PoP active order is corrupt")
		}
		account, readErr := db.getDBAccount(context.Background(),
			order.AccountID)
		if readErr != nil || account.Status != acme.StatusValid {
			return errors.New("ACME PoP active slot references an inactive account")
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
	incidentCount, incidentByAccount, err := db.countPoPIncidents(activeOrders)
	if err != nil || len(activeOrders)+incidentCount > capacity {
		return errors.New("ACME PoP incidents exceed configured capacity or are corrupt")
	}
	for accountID, count := range incidentByAccount {
		if activePerAccount[accountID]+count > perAccount {
			return errors.New("ACME PoP incidents exceed per-account capacity")
		}
	}
	rebuilt, err := db.buildPoPCapacityIndex(prior)
	if err != nil && prior > 0 {
		return err
	}
	if versioned {
		storedIndex, err := db.db.Get(popMetadataTable,
			[]byte(popIndexKey))
		if err != nil {
			return errors.New("ACME PoP capacity index is missing")
		}
		encoded, err := json.Marshal(rebuilt)
		if err != nil || !bytes.Equal(storedIndex, encoded) {
			return errors.New("ACME PoP capacity index differs from durable state")
		}
	}
	if capacity != prior || !versioned {
		index, err := db.buildPoPCapacityIndex(capacity)
		if err != nil {
			return err
		}
		encodedIndex, err := json.Marshal(index)
		if err != nil {
			return err
		}
		generation := uint64(1)
		var oldGeneration []byte
		if versioned {
			generation, err = db.readPoPGeneration()
			if err != nil || generation == math.MaxUint64 {
				return errors.New("ACME PoP generation is corrupt or exhausted")
			}
			generation++
			oldGeneration = []byte(strconv.FormatUint(generation-1, 10))
		} else if _, err := db.db.Get(popMetadataTable,
			[]byte("generation")); !nosql.IsErrNotFound(err) {
			return errors.New("ACME PoP legacy metadata has an unexpected generation")
		}
		tx := new(database.Tx)
		if db.sqlShared {
			tx.Cmp(popMetadataTable, []byte(metadataKey), stored)
			tx.Cmp(popMetadataTable, []byte("generation"), oldGeneration)
			if versioned {
				priorIndex, err := db.db.Get(popMetadataTable,
					[]byte(popIndexKey))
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
	db.popCapacity = capacity
	db.popAccountCapacity = perAccount
	db.popOrderBytes = orderBytes
	db.popReady = false
	db.popStarted = false
	return nil
}

// SetPoPSQLConflictRetries selects the number of full-intent retries after a
// confirmed SQL comparison rollback. It has no effect on local backends.
func (db *DB) SetPoPSQLConflictRetries(retries int) error {
	if db == nil || retries < 0 ||
		retries > config.MaxPoPSQLConflictRetries ||
		db.sqlShared && retries == 0 {
		return errors.New("invalid ACME PoP SQL conflict retry budget")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if db.popStarted || db.popReady {
		return errors.New("ACME PoP retry budget cannot change while active")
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
	if db == nil {
		return errors.New("ACME PoP store is absent")
	}
	for attempt := 0; attempt <= db.popSQLConflictRetries; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		err := db.createPoPOrderOnce(ctx, order, authorizations, verifier)
		if !db.sqlShared || !errors.Is(err, database.ErrCompareFailed) {
			return err
		}
		resetPoPIDs(order, authorizations)
	}
	return errors.New("ACME PoP SQL conflict retry budget is exhausted")
}

func (db *DB) createPoPOrderOnce(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization, verifier [sha256.Size]byte,
) error {
	if ctx == nil || ctx.Err() != nil || order == nil || !order.PoP.Valid() ||
		order.ID != "" || order.AccountID == "" || order.ProvisionerID == "" ||
		order.Status != acme.StatusPending || !time.Now().Before(order.ExpiresAt) ||
		verifier == [sha256.Size]byte{} || len(authorizations) == 0 ||
		len(authorizations) != len(order.Identifiers) ||
		len(order.Identifiers) > acme.MaxPoPIdentifiers {
		return acme.NewError(acme.ErrorMalformedType, "invalid PoP order")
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
		NotAfter: order.NotAfter, CreatedAt: clock.Now(),
		ExpiresAt: order.ExpiresAt, PoP: order.PoP,
	}
	for index := range projected.AuthorizationIDs {
		projected.AuthorizationIDs[index] = placeholderID
	}
	projectedBytes, err := json.Marshal(projected)
	if err != nil {
		return err
	}
	if len(projectedBytes) > orderBytes {
		return acme.NewError(acme.ErrorMalformedType,
			"PoP order exceeds configured stored size")
	}
	popAuthorizations := 0
	var popChallenge *acme.Challenge
	for index, authorization := range authorizations {
		if authorization == nil || authorization.ID != "" ||
			authorization.AccountID != order.AccountID ||
			!matchesPoPOrderIdentifier(order.Identifiers[index], authorization) ||
			authorization.Status != acme.StatusPending ||
			len(authorization.Challenges) == 0 {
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
		popChallenge.ChallengeCiphertext == "" {
		return acme.NewError(acme.ErrorMalformedType, "PoP challenge key or ciphertext is invalid")
	}

	// Account mutations take accountMu first. The account order index then
	// precedes PoP allocation; legacy index reads use this order.
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	ordersByAccountMux.Lock()
	defer ordersByAccountMux.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if !db.popSupported || !db.popReady || db.popCapacity <= 0 ||
		db.popAccountCapacity <= 0 || db.popOrderBytes <= 0 {
		return acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP storage is unavailable")
	}
	if err := db.capturePoPSQLGeneration(); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	account, accountRaw, err := db.readPoPAccountForMutation(ctx,
		order.AccountID)
	if err != nil || account.Status != acme.StatusValid ||
		!accountMatchesPoPProvisioner(account, order.ProvisionerID, order.PoP) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive or belongs to another provisioner")
	}
	index, err := db.readPoPCapacityIndex()
	if err != nil {
		db.popReady = false
		return acme.NewErrorISE("ACME PoP capacity index is unavailable")
	}
	available := index.firstFree()
	accountSlots, err := db.readPoPAccountSlots(order.AccountID,
		db.popCapacity)
	if err != nil {
		return acme.NewErrorISE("ACME PoP account index is inconsistent")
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
	if _, err := db.readPoPSlot(available); !nosql.IsErrNotFound(err) {
		db.popReady = false
		return acme.NewErrorISE("ACME PoP free slot is not empty")
	}
	if err := assignPoPIDs(order, authorizations); err != nil {
		return err
	}
	if err := db.ensurePoPIDsFree(order, authorizations); err != nil {
		return err
	}
	var priorOrders []string
	ordersBytes, err := db.db.Get(ordersByAccountIDTable,
		[]byte(order.AccountID))
	if err == nil {
		if err := json.Unmarshal(ordersBytes, &priorOrders); err != nil {
			return errors.New("ACME account order index is corrupt")
		}
	} else if !nosql.IsErrNotFound(err) {
		return err
	}
	indexBytes, err := json.Marshal(append(priorOrders, order.ID))
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(order.AccountID), accountRaw)
		tx.Cmp(ordersByAccountIDTable, []byte(order.AccountID),
			ordersBytes)
		tx.Cmp(orderTable, []byte(order.ID), nil)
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
				Target: challenge.Target, CreatedAt: clock.Now(),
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
			Token: authorization.Token, ChallengeIDs: challengeIDs,
			CreatedAt: clock.Now(), ExpiresAt: authorization.ExpiresAt,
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
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(encoded) > db.popOrderBytes {
		return acme.NewError(acme.ErrorMalformedType,
			"PoP order exceeds configured stored size")
	}
	tx.Set(orderTable, []byte(order.ID), encoded)
	ref := popActiveRef{
		Version: 1, OrderID: order.ID,
		ChallengeID: popChallenge.ID, ExpiresAt: order.ExpiresAt,
	}
	encoded, err = json.Marshal(ref)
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
	tx.Set(ordersByAccountIDTable, []byte(order.AccountID), indexBytes)
	if err := db.updatePoPAtomic(tx); err != nil {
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
	encoded, err := db.db.Get(popActiveTable, popSlotKey(slot))
	if err != nil {
		return popActiveRef{}, err
	}
	if len(encoded) > 512 {
		return popActiveRef{}, errors.New("ACME PoP active slot exceeds metadata bound")
	}
	var ref popActiveRef
	if err := json.Unmarshal(encoded, &ref); err != nil {
		return popActiveRef{}, err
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

func (db *DB) ensurePoPIDsFree(order *acme.Order,
	authorizations []*acme.Authorization,
) error {
	objects := []struct {
		table []byte
		id    string
	}{{orderTable, order.ID}}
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
		_, err := db.db.Get(object.table, []byte(object.id))
		if err == nil {
			return errors.New("ACME PoP resource ID collision")
		}
		if !nosql.IsErrNotFound(err) {
			return err
		}
	}
	return nil
}
