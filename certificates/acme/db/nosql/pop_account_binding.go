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

// A name is routing metadata, not an identity. Never let a new provisioner
// with a reused name inherit an account's order.
func accountMatchesPoPProvisioner(account *dbAccount, provisionerID string,
	binding *acme.PoPOrderBinding,
) bool {
	return account != nil && binding != nil && binding.ProvisionerName != "" &&
		provisionerID != "" && account.ProvisionerID == provisionerID
}

// A rollover cannot transfer an unclaimed proof to another key or generation.
// Once claimed, result preservation and observation use the account identity:
// rotating a valid key must not discard a signature or permit another one.
func poPAccountMaySign(account *dbAccount, provisionerID string, binding *acme.PoPOrderBinding) bool {
	return accountMatchesPoPProvisioner(account, provisionerID, binding) &&
		account.Status == acme.StatusValid &&
		matchesPoPAccountKey(account.Key, account.KeyGeneration, binding)
}
