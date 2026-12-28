// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "testing"

func TestConditionalRecordValidation(t *testing.T) {
	for _, bucket := range []string{"", "x; DROP TABLE x", "a.b", "a" + string([]byte{0}), "1bad"} {
		if err := ValidateRecord([]byte(bucket), []byte("key"), []byte("value")); err == nil {
			t.Errorf("accepted invalid table %q", bucket)
		}
	}
	for _, value := range [][]byte{nil, make([]byte, MaxBoundedGetValueBytes+1)} {
		if err := ValidateRecord([]byte("valid_table"), []byte("key"), value); err == nil {
			t.Fatal("accepted invalid record")
		}
	}
	if err := ValidateRecord([]byte("valid_table"), []byte("key"), []byte{}); err != nil {
		t.Fatal(err)
	}
}
func TestRangeValidation(t *testing.T) {
	good := RangeOptions{First: []byte{0}, Last: []byte{255}, Limit: 1, MaxValueBytes: 32}
	if err := ValidateRange([]byte("records"), good); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*RangeOptions){
		func(o *RangeOptions) { o.Limit = 0 },
		func(o *RangeOptions) { o.MaxValueBytes = 0 },
		func(o *RangeOptions) { o.First = nil },
		func(o *RangeOptions) { o.Last = []byte{0}; o.First = []byte{1} },
	} {
		invalid := good
		change(&invalid)
		if err := ValidateRange([]byte("records"), invalid); err == nil {
			t.Fatal("accepted invalid range")
		}
	}
}
