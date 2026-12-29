// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"testing"
	"time"
)

func TestLDPCompanionSelection(t *testing.T) {
	now := time.Unix(1800000000, 0)
	// A repeated empty interval must not mask the preceding valid landmark.
	active := []ledger.Landmark{
		{Number: 3, Size: 16, Expires: now.Unix() + 10},
		{Number: 2, Size: 12, Expires: now.Unix() + 1},
		{Number: 1, Size: 12, Expires: now.Unix() + 1},
		{Number: 0, Size: 0},
	}
	left, right, err := merkle.Cover(0, 12)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ldpCompanionInterval(active, now, left)
	if err != nil || other != right {
		t.Fatal("canonical companion", other, err)
	}
	if _, err := ldpCompanionInterval(active, now.Add(time.Second), left); err == nil {
		t.Fatal("expired landmark selected")
	}
	single := []ledger.Landmark{{Number: 1, Size: 1, Expires: now.Unix() + 1}, {Number: 0, Size: 0}}
	left, right, err = merkle.Cover(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err = ldpCompanionInterval(single, now, left)
	if err != nil || other != right || other.Start != other.End {
		t.Fatal("empty companion", other, err)
	}
	if _, err := ldpCompanionInterval(single, now, merkle.Interval{Start: 8, End: 12}); err == nil {
		t.Fatal("foreign interval selected")
	}
}
