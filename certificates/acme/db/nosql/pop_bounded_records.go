// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func (db *DB) getPoPDBOrder(ctx context.Context, id string) (*dbOrder, error) {
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return nil, err
	}
	order, err := db.loadOrderV3(ctx, id)
	if err != nil {
		return nil, err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		len(order.Identifiers) > acme.MaxPoPIdentifiers ||
		len(order.AuthorizationIDs) > acme.MaxPoPIdentifiers ||
		(len(order.coreRaw) > db.popOrderBytes && db.popOrderBytes > 0) {
		return nil, acme.NewErrorISE("PoP order identity or stored size is invalid")
	}
	return order, nil
}

func (db *DB) getPoPOrder(ctx context.Context, id string) (*acme.Order, error) {
	order, err := db.getPoPDBOrder(ctx, id)
	if err != nil {
		return nil, err
	}
	if order.PoP == nil {
		return nil, acme.NewErrorISE("PoP order binding is absent")
	}
	return dbOrderToACME(order)
}

func (db *DB) getPoPDBAccount(ctx context.Context, id string) (*dbAccount, error) {
	data, err := db.getBoundedContext(ctx, accountTable, []byte(id),
		maxClassicSQLAccountRecordBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("error loading PoP account %s: %w", id, err)
	}
	var account dbAccount
	if err := json.Unmarshal(data, &account); err != nil {
		return nil, fmt.Errorf("error decoding PoP account %s: %w", id, err)
	}
	if account.ID != id {
		return nil, acme.NewErrorISE("PoP account identity is invalid")
	}
	return &account, nil
}

func (db *DB) getPoPDBAuthz(ctx context.Context, id string) (*dbAuthz, error) {
	data, err := db.getBoundedContext(ctx, authzTable, []byte(id),
		maxClassicSQLAuthorizationRecordBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "authz %s not found", id)
	}
	if err != nil {
		return nil, fmt.Errorf("error loading PoP authz %s: %w", id, err)
	}
	var authz dbAuthz
	if err := json.Unmarshal(data, &authz); err != nil {
		return nil, fmt.Errorf("error decoding PoP authz %s: %w", id, err)
	}
	if authz.ID != id || len(authz.ChallengeIDs) > acme.MaxPoPIdentifiers {
		return nil, acme.NewErrorISE("PoP authorization identity or challenge capacity is invalid")
	}
	return &authz, nil
}

func (db *DB) getPoPDBChallenge(ctx context.Context, id string) (*dbChallenge, error) {
	data, err := db.getBoundedContext(ctx, challengeTable, []byte(id),
		database.MaxBoundedGetValueBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType, "challenge %s not found", id)
	}
	if err != nil {
		return nil, fmt.Errorf("error loading PoP challenge %s: %w", id, err)
	}
	var challenge dbChallenge
	if err := json.Unmarshal(data, &challenge); err != nil {
		return nil, fmt.Errorf("error decoding PoP challenge %s: %w", id, err)
	}
	if challenge.ID != id {
		return nil, acme.NewErrorISE("PoP challenge identity is invalid")
	}
	return &challenge, nil
}

func (db *DB) getPoPCertificate(ctx context.Context, id string) (*acme.Certificate, error) {
	data, err := db.getBoundedContext(ctx, certTable, []byte(id),
		maxClassicSQLCertificateRecordBytes)
	if nosql.IsErrNotFound(err) {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"certificate %s not found", id)
	}
	if err != nil {
		return nil, fmt.Errorf("error loading PoP certificate %s: %w", id, err)
	}
	certificate, err := decodeDBCertificate(id, data)
	if err != nil {
		return nil, err
	}
	if certificate.ID != id {
		return nil, acme.NewErrorISE("PoP certificate identity is invalid")
	}
	return certificate, nil
}
