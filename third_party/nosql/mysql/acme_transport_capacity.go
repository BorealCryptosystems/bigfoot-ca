//go:build !nomysql

// Modified by BorealCryptosystems in 2026 for bounded ACME SQL values.

package mysql

import (
	"errors"
	"fmt"
	"strings"
)

// VerifyACMETransportCapacity checks the current and next-connection server
// policy plus the configured Go driver packet ceiling. Each ACME SQL write
// carries one bounded value, its key and statement framing in one packet.
func (db *DB) VerifyACMETransportCapacity(maxValueBytes int) error {
	if db == nil || db.db == nil || maxValueBytes <= 0 ||
		maxValueBytes > maxF4ValueBytes {
		return errors.New("invalid ACME SQL transport capacity request")
	}
	// The second value-sized margin covers the key, SQL statement and binary
	// protocol framing without relying on a server's minimum packet setting.
	required := int64(maxValueBytes) * 2
	if db.clientMaxPacket != 0 && int64(db.clientMaxPacket) < required {
		return fmt.Errorf("MySQL client packet ceiling is below %d bytes",
			required)
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	var globalPacket, sessionPacket int64
	var globalMode, sessionMode string
	if err := db.db.QueryRowContext(ctx,
		`SELECT @@GLOBAL.max_allowed_packet, @@SESSION.max_allowed_packet,
		@@GLOBAL.sql_mode, @@SESSION.sql_mode`).Scan(
		&globalPacket, &sessionPacket, &globalMode, &sessionMode); err != nil {
		return fmt.Errorf("MySQL ACME transport policy is unavailable: %w", err)
	}
	if globalPacket < required || sessionPacket < required {
		return fmt.Errorf("MySQL server packet ceiling is below %d bytes",
			required)
	}
	if !mysqlStrictMode(globalMode) || !mysqlStrictMode(sessionMode) {
		return errors.New("MySQL strict SQL mode is required for ACME values")
	}
	return nil
}

func mysqlStrictMode(value string) bool {
	for _, mode := range strings.Split(strings.ToUpper(value), ",") {
		switch strings.TrimSpace(mode) {
		case "STRICT_ALL_TABLES", "STRICT_TRANS_TABLES":
			return true
		}
	}
	return false
}
