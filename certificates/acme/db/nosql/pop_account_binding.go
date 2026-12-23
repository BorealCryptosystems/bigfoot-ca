// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// matchesPoPAccountKey binds the key that authenticated the request to
// the key and generation recorded at newOrder, independently of the kid.
func matchesPoPAccountKey(key *jose.JSONWebKey, generation uint64, binding *acme.PoPOrderBinding) bool {
	if key == nil || !key.Valid() || !key.IsPublic() || binding == nil ||
		generation != binding.AccountKeyGeneration {
		return false
	}
	fingerprint, err := acme.KeyToID(key)
	return err == nil && fingerprint == binding.AccountKeyID
}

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
