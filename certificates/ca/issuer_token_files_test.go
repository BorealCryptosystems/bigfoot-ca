// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

func issuerTokenTestKey(t *testing.T) (crypto.Signer, issuers.Source, *IssuerTokenKey, *IssuerTokenManager, func()) {
	t.Helper()
	module, token, pin := os.Getenv("BIGFOOT_PKCS11_TEST_MODULE"), os.Getenv("BIGFOOT_PKCS11_TEST_TOKEN"), os.Getenv("BIGFOOT_PKCS11_TEST_PIN")
	require.NotEmpty(t, module)
	require.NotEmpty(t, token)
	require.NotEmpty(t, pin)
	moduleBytes, err := os.ReadFile(module)
	require.NoError(t, err)
	digest := sha256.Sum256(moduleBytes)
	managerURI := uri.New("pkcs11", url.Values{
		"module-path": {module}, "module-sha256": {hex.EncodeToString(digest[:])},
		"token": {token}, "sign-timeout": {"300s"},
	}).String()
	instance, err := IssuerTokenInstance(managerURI)
	require.NoError(t, err)
	manager, err := pkcs11.New(t.Context(), apiv1.Options{Type: apiv1.PKCS11, URI: managerURI, Pin: pin})
	require.NoError(t, err)
	closeProvider := sync.OnceFunc(func() { require.NoError(t, manager.Close()) })
	t.Cleanup(closeProvider)
	id := uuid.New()
	keyURI := uri.New("pkcs11", url.Values{"id": {hex.EncodeToString(id[:])}, "object": {uuid.NewString()}}).String()
	key, err := manager.CreateKey(&apiv1.CreateKeyRequest{Name: keyURI, SignatureAlgorithm: apiv1.ECDSAWithSHA256})
	require.NoError(t, err)
	signer, err := manager.CreateSigner(&key.CreateSignerRequest)
	require.NoError(t, err)
	pinFile := filepath.Join(t.TempDir(), "pin")
	require.NoError(t, os.WriteFile(pinFile, []byte(pin), 0600))
	source := issuers.Token(decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, manager, instance, keyURI, "")
	return signer, source, &IssuerTokenKey{Manager: "token", Primary: keyURI},
		&IssuerTokenManager{Name: "token", URI: managerURI, PINFile: pinFile}, closeProvider
}
