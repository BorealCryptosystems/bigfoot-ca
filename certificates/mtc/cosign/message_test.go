// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestMessageWireAndRefusals(t *testing.T) {
	var hash merkle.Hash
	hash[0] = 0xab
	got, err := Message("oid/ca", "oid/ca.0.1", 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte("subtree/v1\n\x00\x06oid/ca\x00\x00\x00\x00\x00\x00\x00\x00\x0aoid/ca.0.1\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"), hash[:]...)
	if !bytes.Equal(got, want) {
		t.Fatalf("message encoding: %x, want %x", got, want)
	}
	for _, args := range []struct {
		name   string
		origin string
		time   uint64
		start  uint64
		end    uint64
	}{
		{"", "oid/ca.0.1", 0, 0, 1},
		{"oid/ca", "bad\norigin", 0, 0, 1},
		{"oid/ca", "oid/ca.0.1", 0, 1, 1},
		{"oid/ca", "oid/ca.0.1", 1, 1, 2},
	} {
		if _, err := Message(args.name, args.origin, args.time, args.start, args.end, hash); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid message accepted: %+v, %v", args, err)
		}
	}
}

func TestNoteLineAndText(t *testing.T) {
	root := merkle.EmptyHash()
	text, err := NoteText("oid/ca.0.1", 0, root)
	if err != nil {
		t.Fatal(err)
	}
	want := "oid/ca.0.1\n0\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n"
	if string(text) != want {
		t.Fatalf("checkpoint text: %q", text)
	}
	if _, err := NoteLine("oid/ca", make([]byte, 1312), 0, []byte("short")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short signature accepted: %v", err)
	}
	line, err := NoteLine("oid/ca", make([]byte, 1312), 2, make([]byte, 2420))
	if err != nil || !bytes.HasPrefix(line, []byte("— oid/ca ")) || line[len(line)-1] != '\n' {
		t.Fatalf("note line: %q, %v", line, err)
	}
}
