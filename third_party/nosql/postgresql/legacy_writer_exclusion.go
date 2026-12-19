//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// MigrationTargetIdentity binds the read-only preflight and DDL handles to
// the same database/schema and running PostgreSQL server instance.
func (db *DB) MigrationTargetIdentity(ctx context.Context) ([]byte, error) {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("PostgreSQL migration target is unavailable")
	}
	queryCtx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var databaseName, schemaName, address string
	var port int
	var started time.Time
	if err := db.db.QueryRowContext(queryCtx, `
		SELECT current_database(), current_schema(),
		       COALESCE(inet_server_addr()::text, ''),
		       COALESCE(inet_server_port(), 0),
		       pg_postmaster_start_time()`).Scan(&databaseName, &schemaName,
		&address, &port, &started); err != nil {
		return nil, fmt.Errorf("inspect PostgreSQL migration target: %w", err)
	}
	if databaseName == "" || schemaName == "" || started.IsZero() {
		return nil, errors.New("PostgreSQL migration target is incomplete")
	}
	return json.Marshal(struct {
		Database string    `json:"database"`
		Schema   string    `json:"schema"`
		Address  string    `json:"address"`
		Port     int       `json:"port"`
		Started  time.Time `json:"started"`
	}{databaseName, schemaName, address, port, started.UTC()})
}

// VerifyLegacyWriterExclusion checks database-enforced NOLOGIN and the
// absence of established sessions for each operator-inventoried old login.
// The operator owns inventory completeness and native signer drainage.
func (db *DB) VerifyLegacyWriterExclusion(ctx context.Context,
	migrationPrincipal string, oldPrincipals []string,
) error {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		migrationPrincipal == "" || len(oldPrincipals) == 0 ||
		len(oldPrincipals) > 1024 {
		return errors.New("invalid PostgreSQL legacy writer inventory")
	}
	queryCtx, cancel := context.WithTimeout(ctx, db.operationTimeout)
	defer cancel()
	var current, session string
	var canInspectAll bool
	if err := db.db.QueryRowContext(queryCtx, `
		SELECT current_user, session_user,
		       r.rolsuper OR pg_has_role(current_user,
		           'pg_read_all_stats', 'MEMBER')
		FROM pg_roles AS r WHERE r.rolname = current_user`).Scan(
		&current, &session, &canInspectAll); err != nil {
		return fmt.Errorf("inspect PostgreSQL migration role: %w", err)
	}
	if current != migrationPrincipal || session != migrationPrincipal ||
		!canInspectAll {
		return errors.New("PostgreSQL migration principal or session visibility differs")
	}
	seen := make(map[string]struct{}, len(oldPrincipals))
	for _, principal := range oldPrincipals {
		if principal == "" || len(principal) > 63 ||
			principal == migrationPrincipal {
			return errors.New("invalid PostgreSQL old writer principal")
		}
		if _, exists := seen[principal]; exists {
			return errors.New("duplicate PostgreSQL old writer principal")
		}
		seen[principal] = struct{}{}
		var oid uint32
		var canLogin bool
		if err := db.db.QueryRowContext(queryCtx, `
			SELECT oid, rolcanlogin FROM pg_roles WHERE rolname = $1`,
			principal).Scan(&oid, &canLogin); err != nil {
			return fmt.Errorf("inspect PostgreSQL old writer %q: %w",
				principal, err)
		}
		if canLogin {
			return fmt.Errorf("PostgreSQL old writer %q can still log in",
				principal)
		}
		var sessions int64
		if err := db.db.QueryRowContext(queryCtx, `
			SELECT count(*) FROM pg_stat_activity WHERE usesysid = $1`,
			oid).Scan(&sessions); err != nil {
			return fmt.Errorf("inspect PostgreSQL sessions for %q: %w",
				principal, err)
		}
		if sessions != 0 {
			return fmt.Errorf("PostgreSQL old writer %q retains sessions",
				principal)
		}
	}
	return nil
}
