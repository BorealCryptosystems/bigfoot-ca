//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MigrationTargetIdentity binds preflight and DDL handles to the same schema
// on the same MySQL server instance.
func (db *DB) MigrationTargetIdentity(ctx context.Context) ([]byte, error) {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("MySQL migration target is unavailable")
	}
	queryCtx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var schema, serverUUID string
	if err := db.db.QueryRowContext(queryCtx,
		`SELECT DATABASE(), @@GLOBAL.server_uuid`).Scan(
		&schema, &serverUUID); err != nil {
		return nil, fmt.Errorf("inspect MySQL migration target: %w", err)
	}
	if schema == "" || serverUUID == "" {
		return nil, errors.New("MySQL migration target is incomplete")
	}
	return json.Marshal(struct {
		Schema     string `json:"schema"`
		ServerUUID string `json:"serverUUID"`
	}{schema, serverUUID})
}

// VerifyLegacyWriterExclusion requires each inventoried account to be locked
// and without any established session under that user name. PROCESS and
// mysql.user read access are required so a partial process list cannot pass.
func (db *DB) VerifyLegacyWriterExclusion(ctx context.Context,
	migrationPrincipal string, oldPrincipals []string,
) error {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		migrationPrincipal == "" || len(oldPrincipals) == 0 ||
		len(oldPrincipals) > 1024 {
		return errors.New("invalid MySQL legacy writer inventory")
	}
	queryCtx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var current string
	if err := db.db.QueryRowContext(queryCtx,
		`SELECT CURRENT_USER()`).Scan(&current); err != nil {
		return fmt.Errorf("inspect MySQL migration principal: %w", err)
	}
	if current != migrationPrincipal {
		return errors.New("MySQL migration principal differs")
	}
	var matching int64
	var processPrivilege string
	if err := db.db.QueryRowContext(queryCtx, `
		SELECT COUNT(*), COALESCE(MAX(Process_priv), '')
		FROM mysql.user WHERE CONCAT(User, '@', Host) = ?`,
		current).Scan(&matching, &processPrivilege); err != nil {
		return fmt.Errorf("inspect MySQL migration visibility: %w", err)
	}
	if matching != 1 || processPrivilege != "Y" {
		return errors.New("MySQL migration role cannot inspect every session")
	}
	seen := make(map[string]struct{}, len(oldPrincipals))
	for _, principal := range oldPrincipals {
		separator := strings.LastIndexByte(principal, '@')
		if principal == migrationPrincipal || separator < 1 ||
			separator == len(principal)-1 || len(principal) > 288 {
			return errors.New("invalid MySQL old writer account")
		}
		if _, exists := seen[principal]; exists {
			return errors.New("duplicate MySQL old writer account")
		}
		seen[principal] = struct{}{}
		user, host := principal[:separator], principal[separator+1:]
		var locked string
		if err := db.db.QueryRowContext(queryCtx, `
			SELECT account_locked FROM mysql.user
			WHERE User = ? AND Host = ?`, user, host).Scan(&locked); err != nil {
			return fmt.Errorf("inspect MySQL old writer %q: %w",
				principal, err)
		}
		if locked != "Y" {
			return fmt.Errorf("MySQL old writer %q is not locked",
				principal)
		}
		var sessions int64
		if err := db.db.QueryRowContext(queryCtx, `
			SELECT COUNT(*) FROM information_schema.PROCESSLIST
			WHERE USER = ?`, user).Scan(&sessions); err != nil {
			return fmt.Errorf("inspect MySQL sessions for %q: %w",
				principal, err)
		}
		if sessions != 0 {
			return fmt.Errorf("MySQL old writer %q retains sessions",
				principal)
		}
	}
	return nil
}
