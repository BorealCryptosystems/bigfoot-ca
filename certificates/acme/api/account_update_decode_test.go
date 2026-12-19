// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import "testing"

func TestDecodeAccountUpdateDistinguishesEmptyAndMissingContacts(t *testing.T) {
	for _, sample := range []struct {
		body    string
		present bool
	}{
		{`{}`, false},
		{`{"contact":[]}`, true},
	} {
		update, err := decodeAccountUpdate([]byte(sample.body))
		if err != nil {
			t.Fatal(err)
		}
		if (update.Contact != nil) != sample.present || len(update.Contact) != 0 {
			t.Fatalf("contact from %s = %#v", sample.body, update.Contact)
		}
	}
}

func TestDecodeAccountUpdateRejectsAmbiguousKnownFields(t *testing.T) {
	for _, body := range []string{
		`{"contact":null}`,
		`{"status":null}`,
		`{"status":""}`,
		`{"Contact":[]}`,
		`{"contact":[],"Contact":["mailto:other@example.org"]}`,
		`{"status":"deactivated","status":"valid"}`,
		`{"contact":[],"\u0063ontact":[]}`,
		`{"contact":[]} {}`,
	} {
		if _, err := decodeAccountUpdate([]byte(body)); err == nil {
			t.Fatalf("ambiguous account update %q accepted", body)
		}
	}
}
