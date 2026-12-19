// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"strings"
	"testing"
)

func TestSaveMarshalErrorDoesNotExposeValue(t *testing.T) {
	secret := "private-hmac-sentinel"
	db := new(DB)
	if err := db.save(context.Background(), "id", errorThrower(secret),
		nil, "external_account_key", externalAccountKeyTable); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("secret was exposed in storage error: %v", err)
	}
}
