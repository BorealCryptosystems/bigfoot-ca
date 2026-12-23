// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pemutil

import (
	"bytes"
	"crypto/aes"
	"encoding/asn1"
)

// IsProtectedKEMEnvelope checks the complete PBES2 envelope produced by
// Serialize for local KEM private keys before performing a password KDF.
// This check authenticates neither the password nor the plaintext key.
func IsProtectedKEMEnvelope(der []byte) bool {
	if len(der) == 0 || len(der) > 8192 {
		return false
	}
	var pki encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &pki)
	if err != nil || len(rest) != 0 || !pki.Algo.Algorithm.Equal(oidPBES2) {
		return false
	}
	params := pki.Algo.Parameters
	kdf := params.KeyDerivationFunc
	prf := kdf.PBKDF2Params.PrfParam
	if !kdf.Algo.Equal(oidPKCS5PBKDF2) || len(kdf.PBKDF2Params.Salt) != PBKDF2SaltSize ||
		kdf.PBKDF2Params.IterationCount != PBKDF2Iterations || !prf.Algo.Equal(oidHMACWithSHA256) ||
		!bytes.Equal(prf.NullParam.FullBytes, asn1.NullBytes) ||
		!params.EncryptionScheme.EncryAlgo.Equal(oidAES256CBC) ||
		len(params.EncryptionScheme.IV) != aes.BlockSize || len(pki.PrivateKey) == 0 || len(pki.PrivateKey)%aes.BlockSize != 0 {
		return false
	}
	canonical, err := asn1.Marshal(pki)
	return err == nil && bytes.Equal(canonical, der)
}
