// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/hex"
	"errors"
	"strings"
)

func validRestorationState(state string) bool {
	if state == "suspended" {
		return true
	}
	value, ok := strings.CutPrefix(state, "sha256:")
	if !ok || len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

// CheckRecoverySuspension blocks ordinary activations and offline tools.
// Only a cold start can validate and consume an independently retained pin.
func (c *Config) CheckRecoverySuspension() error {
	if c == nil || c.Restoration != "" {
		return errors.New("authority suspended for offline reconciliation")
	}
	return nil
}
