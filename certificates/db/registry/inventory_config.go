// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"io"
)

// ReadInventoryConfiguration reads the canonical public registry.json
// configuration retained by the operator. Reading it does not approve its
// identity. InspectInventory independently matches every existing site
// marker and the database. A different authority or epoch is refused.
func ReadInventoryConfiguration(src io.Reader) (Config, error) {
	if src == nil {
		return Config{}, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(src, maxRecord+1))
	if err != nil {
		return Config{}, err
	}
	var c Config
	if len(raw) > maxRecord || canonical(bytes.TrimSpace(raw), &c) != nil || !c.valid() {
		return Config{}, ErrInvalid
	}
	return c, nil
}
