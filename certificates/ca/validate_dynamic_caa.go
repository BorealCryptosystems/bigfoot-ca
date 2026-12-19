// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// A resolver-free CA may have a large admin database, but the safety scan
// must terminate if a broken backend keeps returning fresh cursors.
const maxCAAProvisionerPages = 10000

// validateDynamicCAAProvisioners covers provisioners loaded from the admin DB,
// which are not present in the static configuration validation pass.
func validateDynamicCAAProvisioners(auth *authority.Authority, resolver string) error {
	if resolver != "" {
		return nil
	}
	if auth == nil {
		return errors.New("authority is unavailable for CAA validation")
	}
	return validateLoadedCAAProvisioners(auth.GetProvisioners)
}

func validateLoadedCAAProvisioners(find func(string, int) (provisioner.List, string, error)) error {
	cursor := ""
	seen := make(map[string]struct{})
	for page := 0; page < maxCAAProvisionerPages; page++ {
		items, next, err := find(cursor, 100)
		if err != nil {
			return err
		}
		for _, item := range items {
			if selected, ok := item.(*provisioner.ACME); ok &&
				len(selected.CaaIdentities) > 0 {
				return errors.New("caaResolver is required when caaIdentities is configured")
			}
		}
		if next == "" {
			return nil
		}
		if len(items) == 0 || next == cursor {
			return errors.New("CAA provisioner pagination did not advance")
		}
		if _, repeated := seen[next]; repeated {
			return errors.New("CAA provisioner pagination loop")
		}
		seen[next] = struct{}{}
		cursor = next
	}
	return errors.New("CAA provisioner pagination limit exceeded")
}
