// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

func TestMTCLifecycleOrderRouteID(t *testing.T) {
	client := &ACMEClient{dir: &acmeAPI.Directory{
		NewOrder: "https://ca.example/acme/mtc-test/new-order",
	}}
	finalize := "https://ca.example/acme/mtc-test/order/abc123/finalize"
	for _, tc := range []struct {
		name     string
		endpoint string
		orderID  string
		want     string
	}{
		{"internal ID", finalize, "abc123", "abc123"},
		{"ACME Location", finalize,
			"https://ca.example/acme/mtc-test/order/abc123", "abc123"},
		{"different order", finalize, "def456", ""},
		{"different provisioner",
			"https://ca.example/acme/other/order/abc123/finalize", "abc123", ""},
		{"different origin",
			"https://other.example/acme/mtc-test/order/abc123/finalize", "abc123", ""},
		{"encoded path",
			"https://ca.example/acme/mtc-test/order/%61bc123/finalize", "abc123", ""},
		{"query", finalize + "?override=1", "abc123", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mtcACMEOrderRouteID(client, tc.endpoint, tc.orderID)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("invalid route accepted as %q", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("route ID = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
