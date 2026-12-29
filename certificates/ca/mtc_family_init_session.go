// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

// Initializer reads and its single publication use
// the already verified exclusive initialization session, preserving principal
// exclusion, target binding and atomic marker removal. It owns no connection.
type mtcFamilyInitSession struct {
	*db.DB
	session database.EmptyAuthorityInit
	ctx     context.Context
	tables  [][]byte
	marker  []byte
}

func (s *mtcFamilyInitSession) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if s == nil || s.session == nil {
		return errors.New("MTC family initialization session is unavailable")
	}
	return s.session.Update(ctx, tx)
}

// The existing exclusive initializer verifies all application tables empty on
// its own session. No pooled read may inspect uncommitted PostgreSQL DDL.
func (s *mtcFamilyInitSession) HasAny(table []byte) (bool, error) {
	if s == nil || s.ctx == nil || s.session == nil {
		return false, errMTCServices
	}
	allowed := false
	for _, candidate := range s.tables {
		if bytes.Equal(candidate, table) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false, errMTCServices
	}
	if err := s.session.VerifyExpectedTables(s.ctx, s.tables, emptySQLInitTable, emptySQLInitKey, s.marker); err != nil {
		return false, err
	}
	return false, nil
}

func (s *mtcFamilyInitSession) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	return s.session.GetBounded(ctx, table, key, limit)
}

func (s *mtcFamilyInitSession) GetBounded(table, key []byte, limit int) ([]byte, error) {
	return s.GetBoundedContext(s.ctx, table, key, limit)
}

// A newly prepared family's public view-domain ID contains its random UUIDv4
// followed by sixteen independent random bytes. Both are public identifiers;
// neither establishes physical independence or authorizes a store owner.
func mtcFamilyDomain(view [32]byte) (uuid.UUID, error) {
	var domain uuid.UUID
	copy(domain[:], view[:16])
	if domain.Version() != 4 || domain.Variant() != uuid.RFC4122 {
		return uuid.Nil, errors.New("MTC family view domain is invalid")
	}
	return domain, nil
}
