// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "fmt"

// InventoryLimitError reports only numeric work bounds, never record data.
// Consumed excludes the rejected read; Next is its required cost. Is(err,
// ErrInventoryLimit) remains the stable way to recognize an incomplete scan.
type InventoryLimitError struct {
	Dimension string
	Limit     int64
	Consumed  int64
	Next      int64
}

func (e *InventoryLimitError) Error() string {
	return fmt.Sprintf("registry: inventory %s limit exceeded (limit=%d consumed=%d next=%d)", e.Dimension, e.Limit, e.Consumed, e.Next)
}
func (e *InventoryLimitError) Unwrap() error { return ErrInventoryLimit }

// InventoryReadCost records bounded work, including validating point reads.
// Rows counts all visited keys and point reads. Bytes counts keys and values
// actually selected for decoding; unrelated walked values are not charged.
type InventoryReadCost struct {
	Rows  int64
	Bytes int64
}
