// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestExclusiveSQLAdminJSON(t *testing.T) {
	for _, raw := range []string{
		`{"exclusiveSQLAdmin":false,"exclusiveSQLAdmin":true}`,
		`{"Exclusivesqladmin":true}`,
		`{"exclusiveSQLAdmin":null}`,
		`{"exclusiveSQLAdmin":"true"}`,
	} {
		if err := checkAuthorityProfileJSON([]byte(raw)); err == nil {
			t.Fatal("ambiguous or invalid exclusive administration configuration accepted")
		}
	}
	for _, raw := range []string{`{}`, `{"exclusiveSQLAdmin":false}`, `{"exclusiveSQLAdmin":true}`} {
		if err := checkAuthorityProfileJSON([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
}
