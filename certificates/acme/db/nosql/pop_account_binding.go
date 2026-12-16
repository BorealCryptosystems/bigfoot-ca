// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"

// accountMatchesPoPProvisioner preserves the ACME account identity accepted
// by the existing middleware. Older accounts can have only a provisioner name.
func accountMatchesPoPProvisioner(account *dbAccount, provisionerID string,
	binding *acme.PoPOrderBinding,
) bool {
	if account == nil || binding == nil ||
		provisionerID == "" || binding.ProvisionerName == "" {
		return false
	}
	if account.ProvisionerID != "" {
		return account.ProvisionerID == provisionerID
	}
	return account.ProvisionerName != "" &&
		account.ProvisionerName == binding.ProvisionerName
}
