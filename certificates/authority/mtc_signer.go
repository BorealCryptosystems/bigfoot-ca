// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// LoadMTCCosigner binds one encrypted PKCS#8 ML-DSA-44 key to the public key
// pinned by the MTC trust policy. It uses the authority's existing softkms
// manager and password, without reopening a mutable path or persisting a key
// copy. The caller owns keyPEM; the key manager remains owned by Authority.
func (a *Authority) LoadMTCCosigner(keyPEM []byte,
	public *mldsa.PublicKey,
) (crypto.Signer, error) {
	if a == nil || len(keyPEM) == 0 || len(a.password) == 0 ||
		public == nil ||
		public.Parameters().String() != "ML-DSA-44" {
		return nil, errors.New("MTC cosigner encrypted key and ML-DSA-44 public key are required")
	}
	block, rest := pem.Decode(keyPEM)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("MTC CA signing key must be encrypted")
	}
	manager, _ := issuerUnderlyingManager(a.keyManager)
	return kms.CreateSignerForPublicKey(manager,
		&kmsapi.CreateSignerRequest{
			SigningKeyPEM: keyPEM,
			Password:      a.password,
		}, public)
}
