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
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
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

// LoadMTCCosignerFromKMS binds a token-held ML-DSA-44 key to the public key
// pinned by the MTC trust policy. The URI is interpreted by the configured
// key manager; no private key bytes are exported or persisted by this method.
func (a *Authority) LoadMTCCosignerFromKMS(keyURI string,
	public *mldsa.PublicKey,
) (crypto.Signer, error) {
	if a == nil || keyURI == "" || public == nil ||
		public.Parameters().String() != "ML-DSA-44" {
		return nil, errors.New("MTC cosigner URI and ML-DSA-44 public key are required")
	}
	parsed, err := uri.ParseWithScheme("pkcs11", keyURI)
	if err != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Host != "" || parsed.Path != "" || len(parsed.Values) != 2 ||
		len(parsed.Values["id"]) != 1 || len(parsed.Values["object"]) != 1 ||
		len(parsed.GetEncoded("id")) == 0 || parsed.Get("object") == "" {
		return nil, errors.New("MTC PKCS #11 cosigner URI requires only one ID and one object label")
	}
	manager, _ := issuerUnderlyingManager(a.keyManager)
	if _, ok := manager.(*pkcs11.PKCS11); !ok {
		return nil, errors.New("MTC PKCS#11 cosigner requires a PKCS#11 key manager")
	}
	return kms.CreateSignerForPublicKey(manager,
		&kmsapi.CreateSignerRequest{
			SigningKey:       keyURI,
			SignatureProfile: "ML-DSA-44",
		}, public)
}
