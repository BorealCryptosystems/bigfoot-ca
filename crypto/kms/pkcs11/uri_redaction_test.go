// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build cgo && !nopkcs11

package pkcs11

import (
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

func TestPKCS11URISecretIsAbsentFromValidationErrors(t *testing.T) {
	const secret = "pin-redaction-sentinel"
	uri := "pkcs11:token=example?pin-value=" + secret
	_, _, parseErr := parseObject(uri)
	_, generateErr := generateKey(nil, &apiv1.CreateKeyRequest{Name: uri})
	_, certificateErr := findCertificate(nil, uri)
	for _, err := range []error{parseErr, generateErr, certificateErr} {
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("PKCS#11 URI secret escaped in error: %v", err)
		}
	}
}
