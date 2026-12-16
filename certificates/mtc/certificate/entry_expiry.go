// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"encoding/asn1"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// EntryExpiry returns the certificate notAfter second recorded in one exact
// MTC log entry. An empty or non-certificate entry has no expiry obligation.
// The landmark allocator calls this under its write transaction; a malformed
// certificate entry blocks allocation rather than weakening the lifetime rule.
func EntryExpiry(wire []byte) (int64, error) {
	entry, err := merkle.ParseLogEntry(wire)
	if err != nil {
		return 0, ErrCertificate
	}
	if entry.Type == 0 {
		return 0, nil
	}
	if entry.Type != 1 {
		return 0, ErrCertificate
	}
	data := entry.Data
	fields := make([]asn1.RawValue, 0, 9)
	for len(data) > 0 {
		if len(fields) == 9 {
			return 0, ErrCertificate
		}
		var field asn1.RawValue
		data, err = asn1.Unmarshal(data, &field)
		if err != nil {
			return 0, ErrCertificate
		}
		fields = append(fields, field)
	}
	if len(fields) < 6 || fields[0].Class != 2 ||
		fields[0].Tag != 0 ||
		!bytes.Equal(fields[0].Bytes, []byte{0x02, 0x01, 0x02}) ||
		fields[1].Class != 0 || fields[1].Tag != asn1.TagSequence ||
		fields[2].Class != 0 || fields[2].Tag != asn1.TagSequence ||
		fields[3].Class != 0 || fields[3].Tag != asn1.TagSequence ||
		fields[4].Class != 0 || fields[4].Tag != asn1.TagSequence ||
		fields[5].Class != 0 || fields[5].Tag != asn1.TagOctetString ||
		len(fields[5].Bytes) != 32 {
		return 0, ErrCertificate
	}
	previousTag := 0
	for _, field := range fields[6:] {
		if field.Class != 2 || field.Tag <= previousTag || field.Tag > 3 {
			return 0, ErrCertificate
		}
		previousTag = field.Tag
	}
	var validity struct {
		NotBefore time.Time
		NotAfter  time.Time
	}
	rest, err := asn1.Unmarshal(fields[2].FullBytes, &validity)
	if err != nil || len(rest) != 0 || validity.NotAfter.IsZero() ||
		!validity.NotAfter.After(validity.NotBefore) ||
		validity.NotAfter.Unix() <= 0 {
		return 0, ErrCertificate
	}
	return validity.NotAfter.Unix(), nil
}
