// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestC2SPActiveLandmarksExample(t *testing.T) {
	// C2SP mtc-tlog v0.2.0, "Landmarks", publishes this example at
	// Unix time 1700000000. MTC -09 delegates the publication format
	// that MTC -08 described to a serving protocol.
	const document = "42\n" +
		"1234567 1700009800\n" +
		"1230000 1700006200\n" +
		"1225000 1700002600\n" +
		"1220000 1699999000\n"
	now := time.Unix(1700000000, 0).UTC()
	latest, items, err := ParseActiveLandmarks([]byte(document), now,
		len(document), 3)
	if err != nil || latest != 42 || len(items) != 4 ||
		items[0].Number != 42 || items[3].Number != 39 ||
		items[3].Expires >= now.Unix() {
		t.Fatalf("C2SP example rejected: latest=%d items=%+v err=%v",
			latest, items, err)
	}
	encoded, err := MarshalActiveLandmarks(latest, items, now)
	if err != nil || !bytes.Equal(encoded, []byte(document)) {
		t.Fatalf("C2SP example changed on serialization: %v", err)
	}
	if _, _, err := ParseActiveLandmarks([]byte(document), now,
		len(document), 2); !errors.Is(err, ErrLimit) {
		t.Fatal("active-landmark count above the configured limit accepted")
	}
	if _, _, err := ParseActiveLandmarks([]byte(document[:len(document)-1]),
		now, len(document), 3); !errors.Is(err, ErrCorrupt) {
		t.Fatal("example without the final newline accepted")
	}
}

func TestLandmarkExpirationInstant(t *testing.T) {
	landmark := Landmark{Number: 1, Size: 1, Expires: 100}
	previous := Landmark{Number: 0}
	before := time.Unix(100, 0).Add(-time.Nanosecond)
	atExpiry := time.Unix(100, 0)
	if !landmark.ActiveAt(before) || landmark.ActiveAt(atExpiry) ||
		landmark.ActiveAt(atExpiry.Add(time.Nanosecond)) {
		t.Fatal("landmark expiration boundary is not exact")
	}
	if _, err := MarshalActiveLandmarks(1,
		[]Landmark{landmark, previous}, before); err != nil {
		t.Fatalf("active landmark rejected before expiration: %v", err)
	}
	if _, err := MarshalActiveLandmarks(1,
		[]Landmark{landmark, previous}, atExpiry); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expired landmark accepted as active: %v", err)
	}
}
