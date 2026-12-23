// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import "testing"

func FuzzKEMOrder(f *testing.F) {
	f.Add([]byte(`{"identifiers":[{"type":"pop","value":""}],"popKey":"AA"}`))
	f.Add([]byte(`{"pop":true}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		if req, err := DecodeNewOrderRequest(data); err == nil {
			_ = req.Validate()
		}
	})
}
