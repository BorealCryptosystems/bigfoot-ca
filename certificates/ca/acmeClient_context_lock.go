// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"time"
)

// lockAccountOperationContext lets an interrupted command stop waiting for an
// earlier account operation without changing the serialization of mutations.
func (c *ACMEClient) lockAccountOperationContext(ctx context.Context) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if ctx.Done() == nil {
		c.accountOperationMu.Lock()
		return nil
	}
	if c.accountOperationMu.TryLock() {
		if err := ctx.Err(); err != nil {
			c.accountOperationMu.Unlock()
			return err
		}
		return nil
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if !c.accountOperationMu.TryLock() {
				continue
			}
			if err := ctx.Err(); err != nil {
				c.accountOperationMu.Unlock()
				return err
			}
			return nil
		}
	}
}
