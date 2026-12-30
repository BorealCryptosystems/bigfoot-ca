// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import "io"

// OwnResources attaches the provider leases for this independent catalog.
// Call once before handing the catalog to another owner. On success Close
// releases resources only after every signer has retired successfully. A
// refusal leaves resource ownership with the caller.
func (c *Catalog) OwnResources(resources io.Closer) error {
	if c == nil || c.membership == nil || resources == nil {
		return ErrConflict
	}
	c.membership.Lock()
	defer c.membership.Unlock()
	if c.membership.closed || c.membership.resources != nil {
		return ErrConflict
	}
	c.membership.resources = resources
	return nil
}
