// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// storeGenericACMEAccount keeps an independent copy of a validated server
// account. The returned account can contain nested EAB data, so a shallow
// struct copy would still let callers mutate the selected internal state.
func (c *ACMEClient) storeGenericACMEAccount(account *acme.Account) error {
	if c == nil || account == nil {
		return errors.New("ACME account response is missing")
	}
	encoded, err := json.Marshal(account)
	if err != nil || len(encoded) > maxGenericACMEJSONBytes {
		return errors.New("ACME account response cannot be copied")
	}
	var selected acme.Account
	if err := json.Unmarshal(encoded, &selected); err != nil {
		return errors.New("ACME account response cannot be copied")
	}
	c.acc = &selected
	c.genericInactive.Store(selected.Status != acme.StatusValid)
	return nil
}
