// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pemutil

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestKEMEnvelopeBounds(t *testing.T) {
	password := []byte(rand.Text())
	defer clear(password)
	block, err := EncryptPKCS8PrivateKey(rand.Reader, []byte("test data"), password, x509.PEMCipherAES256)
	if err != nil || !IsProtectedKEMEnvelope(block.Bytes) {
		t.Fatal("local envelope rejected", err)
	}
	if IsProtectedKEMEnvelope(append(block.Bytes, 0)) {
		t.Fatal("unconsumed bytes")
	}
	for _, mutate := range []func(*encryptedPrivateKeyInfo){
		func(p *encryptedPrivateKeyInfo) { p.Algo.Parameters.EncryptionScheme.IV = nil },
		func(p *encryptedPrivateKeyInfo) { p.PrivateKey = p.PrivateKey[:1] },
		func(p *encryptedPrivateKeyInfo) { p.Algo.Parameters.KeyDerivationFunc.PBKDF2Params.IterationCount = 0 },
	} {
		var p encryptedPrivateKeyInfo
		if _, err := asn1.Unmarshal(block.Bytes, &p); err != nil {
			t.Fatal(err)
		}
		mutate(&p)
		der, err := asn1.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if IsProtectedKEMEnvelope(der) {
			t.Fatal("malformed envelope accepted")
		}
		if _, err = DecryptPKCS8PrivateKey(der, password); err == nil {
			t.Fatal("malformed envelope decrypted")
		}
	}
}
