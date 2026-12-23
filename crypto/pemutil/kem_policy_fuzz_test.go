// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pemutil

import (
	"encoding/pem"
	"testing"
)

func FuzzKEMPEM(f *testing.F) {
	f.Add([]byte("-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----"))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		if block, _ := pem.Decode(data); block != nil {
			_ = IsProtectedKEMEnvelope(block.Bytes)
		}
		_, _ = ParseCertificateBundle(data)
	})
}
