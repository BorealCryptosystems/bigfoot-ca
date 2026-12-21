// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestSelectOrderProfileRejectsUnavailableAndAmbiguous(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{
			name:    "classic provisioner",
			payload: `{"profile":"mtcshortlived"}`,
		},
		{
			name:    "unknown",
			payload: `{"profile":"unknown"}`,
		},
		{
			name:    "empty",
			payload: `{"profile":""}`,
		},
		{
			name:    "null",
			payload: `{"profile":null}`,
		},
		{
			name:    "number",
			payload: `{"profile":7}`,
		},
		{
			name:    "duplicate",
			payload: `{"profile":"mtcshortlived","profile":"mtcshortlived"}`,
		},
		{
			name:    "long",
			payload: `{"profile":"` + strings.Repeat("x", 65) + `"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var request NewOrderRequest
			if err := json.Unmarshal([]byte(tc.payload), &request); err != nil {
				t.Fatal(err)
			}
			profile, err := selectOrderProfile(context.Background(), "classic",
				request.Profile, []byte(tc.payload))
			if err == nil || err.Type != acme.NewError(
				acme.ErrorInvalidProfileType, "rejected").Type || profile != "" {
				t.Fatalf("profile request was accepted: %q, %v", profile, err)
			}
		})
	}
	if profile, err := selectOrderProfile(context.Background(), "classic",
		nil, []byte(`{"identifiers":[]}`)); err != nil || profile != "" {
		t.Fatalf("profile omission changed: %q, %v", profile, err)
	}
}
