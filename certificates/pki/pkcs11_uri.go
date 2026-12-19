// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
)

// validatePKCS11KMSURI prevents an inline PIN from being written to ca.json.
// The key manager independently validates the module file and token at use.
func validatePKCS11KMSURI(value string) error {
	parsed, err := uri.ParseWithScheme("pkcs11", value)
	if err != nil || parsed.Has("pin-value") ||
		!filepath.IsAbs(parsed.Get("module-path")) ||
		!filepath.IsAbs(parsed.Get("pin-source")) ||
		(parsed.Get("token") == "" && parsed.Get("serial") == "" &&
			parsed.Get("slot-id") == "") {
		return errors.New("PKCS #11 KMS URI requires a pinned absolute module, token selection and absolute PIN source; pin-value is forbidden")
	}
	digest, err := hex.DecodeString(parsed.Get("module-sha256"))
	if err != nil || len(digest) != sha256.Size {
		return errors.New("PKCS #11 KMS URI requires a SHA-256 module pin")
	}
	timeout, err := time.ParseDuration(parsed.Get("sign-timeout"))
	if err != nil || timeout <= 0 {
		return errors.New("PKCS #11 KMS URI requires a positive sign-timeout")
	}
	return nil
}

// ValidatePKCS11KMSURI checks a persisted PQ module configuration without
// opening the module. Errors never include the input URI or PIN source.
func ValidatePKCS11KMSURI(value string) error {
	return validatePKCS11KMSURI(value)
}

// ValidatePKCS11KeyURI accepts only an object ID and label. A key URI is
// persisted in ca.json, so it must not carry a PIN or another secret source.
func ValidatePKCS11KeyURI(value string) error {
	parsed, err := uri.ParseWithScheme("pkcs11", value)
	if err != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Host != "" || parsed.Path != "" || len(parsed.Values) != 2 ||
		len(parsed.Values["id"]) != 1 || len(parsed.Values["object"]) != 1 ||
		len(parsed.GetEncoded("id")) == 0 || parsed.Get("object") == "" {
		return errors.New("PKCS #11 key URI requires only one ID and one object label")
	}
	return nil
}
