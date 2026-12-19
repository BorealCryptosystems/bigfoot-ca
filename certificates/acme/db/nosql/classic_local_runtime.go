// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

// ClassicLocalV3Active selects the one-use embedded signing protocol only
// after offline order migration has published its completion marker.
func (db *DB) ClassicLocalV3Active() (bool, error) {
	if db == nil || db.sqlShared || !db.mtcLifecycleSupported {
		return false, nil
	}
	return db.orderV3Active()
}
